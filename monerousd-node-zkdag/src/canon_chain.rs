// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐ THE CANONICAL TAG CHAIN — the one value a constant node holds of every spend in history (A-F114 phase 2,
//! lane speed5, 2026-11-22; docs/SPENT-SET-GROWTH-DEEP-AUDIT-20261122.md, "FOUND 2026-11-22").
//!
//! User 2026-11-22: *"the memory shouldnt be growing with time"*. A node can drop the spent set only if a spender proves
//! its nullifier absent from every block since its note was made, against a value the node holds. That value must not be
//! a SUM (a forger hits a sum with fake blocks by Wagner's k-tree), so it is a HASH CHAIN in canonical record order
//! (BORROWED: Bitcoin's prev-hash): each record's tags, padded with domain fillers to whole chunks of
//! [`usdm_agg::absence_ssa::CHUNK_TAGS`], step `C' = sponge(C ‖ chunk)`, exactly the step the absence carrier's leaf
//! constrains in circuit. A carrier ending at the node's `C` cannot have been forged backwards (a Poseidon2 preimage).
//!
//! AI RESISTANT: (a) — the carrier is a proof every node checks against this value; the value is a hash chain.
//! ⭐ PERFECT-CHAIN B1 (2026-11-22, FORMAT: a regenesis) — THE SPAN FORM (`usdm_agg::span_chain`): a record steps
//! `C' = sponge(C ‖ L ‖ T ‖ end_aux)` (its leaf tree's root and its tags' digest), and the record that closes a span of
//! [`crate::canon_carrier_core::SPAN`] records also steps `C'' = sponge(C' ‖ S ‖ span_aux)`, `S` the span's sorted tag root,
//! so a carrier proves a note absent from a whole span by one low-leaf step instead of comparing it with every tag.
//! SCALE: one digest; a record costs 4 permutations plus its leaf tree (255 compressions) and tag digest (~33
//! permutations); a span's close builds one sorted tree of at most 4,096 tags (~8 ms MEASURED), nothing per height.
//! O1-FOOTPRINT-REVIEWED: no state here; the node holds one digest and a ring of CANON_RECENT_RECORDS digests.
use usdm_agg::absence_ssa::Lanes;
use usdm_agg::span_chain::{self, SpanRecord};
use usdm_decider::hiding_decider::Fa4;
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use crate::spend_frontier::Digest4;

/// ⭐ THE SWITCH (A-F114): defined once in `params` (the ledger reads it too), re-exported here for the node's readers.
pub use crate::params::{canon_live, CANON_LIVE};

/// Records a node keeps the end and the tags of, newest last, so a carrier ending a few records back still finds its end and
/// the node checks the records after it itself. A constant: a bound on how stale a spender's carrier may be (the wallet
/// extends it; at ~5 s a record, about 85 minutes), never a term in height.
/// SCALE: ~1,024 × 256 tags ≈ 262 k map entries (~13 MB), and the tags and output leaves in the ring (~16 MB), whatever
/// the height.
pub const CANON_RECENT_RECORDS: usize = 1024;

/// ⭐ A-F114 UPGRADE (U2) — records a node holds BELOW the judged window, so it can still serve a joiner whose bundle stands
/// under the tip: a served bundle is up to ~112 fold steps old (`node::join` FREEZE_EVERY 16 × FROZEN_KEPT 7) and a block
/// lays at least one record. Never judged: a spend's end and a tag's presence are read only inside the newest
/// [`CANON_RECENT_RECORDS`] by index ([`CanonRecent::judge_floor`]), so a node that holds the margin and a joiner that does
/// not reach one verdict. SCALE: a constant (+512 records, ~8 MB tags and leaves). cons: that RAM on every node.
pub const CANON_SERVE_MARGIN: usize = 512;

/// ⭐ A-F114 U2 — the records a joiner pulls per answer (the HTTP route's page, ~1 MB at full records).
pub const CANON_PAGE_RECORDS: usize = 64;

/// ⛔ ANCHOR-STILL-BUILDS (lane o1, 2026-12-01): the most blue levels a chosen or admitted window anchor may stand under the block that will
/// carry it (`Node::anchor_young_enough`): half the levels a block keeps its body (`dag::WHOLE_KEEP`), so its window still builds at the
/// carrying block's fold with margin for a lagging fold.
pub const ANCHOR_MAX_AGE: u64 = crate::dag::WHOLE_KEEP / 2;
const _: () = assert!(
    ANCHOR_MAX_AGE + crate::node::locks::CERT_WINDOW_LEVELS + crate::params::RECORD_FOLD_DEPTH_DEFAULT < crate::dag::WHOLE_KEEP,
    "an anchor of the most admitted age must still build its window at its block's fold"
);

/// ⭐ THE RECENT WINDOW (A-F114 2c): the last [`CANON_RECENT_RECORDS`] records' ends and tags, and for every tag in them the
/// newest ordinal that carried it. A spend whose carrier ends at record `T` is spent after `T` iff its nullifier is a tag
/// of a record after `T`: one map lookup.
/// O1-FOOTPRINT-REVIEWED: at most CANON_RECENT_RECORDS records and their tags; the oldest record is evicted on every push.
/// One record the window holds: its chain index, its end value, its tags, its output leaves, and its block's blue score
/// (the coordinate a wallet's scan counts, so its follower absorbs only records its scan has read).
pub type RecentRecord = (u64, Digest4, std::sync::Arc<Vec<[u8; 32]>>, std::sync::Arc<Vec<Digest4>>, u64);

#[derive(Default)]
pub struct CanonRecent {
    ring: std::collections::VecDeque<RecentRecord>,
    newest: std::collections::HashMap<[u8; 32], u64>,
    /// ⭐ B1b — each held record's leaf-tree root `L_i` (`span_chain::leaves_root`), computed once at push, so a spend's
    /// window root costs one tree over at most an epoch's roots, never a re-hash of their leaves.
    /// O1-FOOTPRINT-REVIEWED: one 8-lane root per ring record; the ring holds a constant number of records, and a root leaves
    /// with its record.
    lroot: std::collections::HashMap<u64, Lanes>,
    /// ⭐ B4b — each held epoch close's [`CloseHint`], computed at push when the ring holds its whole epoch (what a page
    /// carries for a joiner). O1-FOOTPRINT-REVIEWED: one hint (96 B) per epoch close the ring holds (at most 3), evicted
    /// with its record.
    hints: std::collections::HashMap<u64, CloseHint>,
    /// ⛔ U-LOCK-9 (2026-11-27) — how many ring records carry each output-leaf list, keyed by [`leaves_digest`], so
    /// [`Self::holds_leaves`] is one lookup instead of a compare against every record (the fold's provisional-row sweep asked it
    /// once per held row per fold step). Kept by the ring's only writers: `push` (its push and pop) and `truncate_from`.
    /// O1-FOOTPRINT-REVIEWED: one 32 B key and a count per ring record, bounded as the ring is.
    leaf_sets: std::collections::HashMap<[u8; 32], u32>,
}

/// ⛔ U-LOCK-9 — one digest of a record's output leaves (blake3 over their canonical bytes), the key [`CanonRecent::holds_leaves`]
/// reads. Two lists with one digest are one list (blake3's collision resistance), so the answer is the list compare's answer.
#[must_use]
pub fn leaves_digest(leaves: &[Digest4]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("monerousd canon window leaves v1");
    for l in leaves {
        h.update(&digest_bytes(l));
    }
    *h.finalize().as_bytes()
}

impl CanonRecent {
    /// ⭐ B4b — the context of the epoch close at record `index`: the start value (the end before the epoch, [`genesis`]
    /// before epoch 0) and the epoch's 511 earlier records' tags and leaf roots, when this ring holds them all.
    #[must_use]
    pub fn epoch_ctx(&self, index: u64) -> Option<EpochCtx> {
        let from = epoch_start(index);
        let start = if from == 0 { genesis() } else { self.range(from - 1, 1).first().filter(|r| r.0 == from - 1).map(|r| r.1)? };
        let recs = self.range(from, (index - from) as usize);
        if recs.len() as u64 != index - from || recs.first().is_some_and(|r| r.0 != from) {
            return None;
        }
        let tags = recs.iter().flat_map(|r| r.2.iter().copied()).collect();
        let ls = recs.iter().map(|r| self.lroot.get(&r.0).copied()).collect::<Option<_>>()?;
        Some(EpochCtx { start, tags, ls })
    }

    /// ⭐ B4b — keep a close's hint checked with its pulled page (`CanonFill`), for a close this ring holds whose epoch it
    /// holds only in part. A hint the ring computed itself is kept.
    pub fn set_hint(&mut self, index: u64, h: CloseHint) {
        if self.ring.iter().any(|r| r.0 == index) {
            self.hints.entry(index).or_insert(h);
        }
    }

    /// ⭐ B4b — the [`CloseHint`] of the epoch close at record `index`, if held.
    #[must_use]
    pub fn close_hint(&self, index: u64) -> Option<CloseHint> {
        self.hints.get(&index).copied()
    }
    /// Record `ordinal` folded with these tags and output leaves, the chain at its end `c`.
    pub fn push(&mut self, ordinal: u64, c: Digest4, tags: std::sync::Arc<Vec<[u8; 32]>>, leaves: std::sync::Arc<Vec<Digest4>>, score: u64) {
        for t in tags.iter() {
            self.newest.insert(*t, ordinal);
        }
        let ll: Vec<Lanes> = leaves.iter().map(to_lanes).collect();
        if let Some(l) = span_chain::leaves_root(&ll) {
            self.lroot.insert(ordinal, l);
        }
        // ⭐ B4b — an epoch close's hint, from the epoch this ring holds (a ring that holds only part of it, after a
        // restore or a pull, keeps no hint for it: its pages carry none and a joiner's strict check refuses that one page)
        if closes_epoch(ordinal) {
            if let Some(h) = self.epoch_ctx(ordinal).and_then(|ctx| close_hint_of(&ctx, &tags, &leaves)) {
                self.hints.insert(ordinal, h);
            }
        }
        // ⛔ U-LOCK-9 (from main): the leaf-set count `holds_leaves` reads in one lookup
        *self.leaf_sets.entry(leaves_digest(&leaves)).or_insert(0) += 1;
        self.ring.push_back((ordinal, c, tags, leaves, score));
        while self.ring.len() > CANON_RECENT_RECORDS + CANON_SERVE_MARGIN {
            if let Some((o, _, old, old_leaves, _)) = self.ring.pop_front() {
                self.lroot.remove(&o);
                self.hints.remove(&o);
                self.forget_leaves(&old_leaves);
                for t in old.iter() {
                    if self.newest.get(t) == Some(&o) {
                        self.newest.remove(t);
                    }
                }
            }
        }
    }

    /// ⭐ B1b — the window root `R` over the leaf roots of the records after `after` up to and including `now`
    /// (`span_chain::window_root`). `None` unless each is held and they fit one epoch; `now == after` is the empty open epoch.
    #[must_use]
    pub fn window_root(&self, after: u64, now: u64) -> Option<Lanes> {
        if now < after || now - after > span_chain::EPOCH_FIXED_RECORDS as u64 {
            return None;
        }
        let ls: Vec<Lanes> = (after + 1..=now).map(|i| self.lroot.get(&i).copied()).collect::<Option<_>>()?;
        span_chain::window_root(&ls)
    }

    /// The record index after the newest held (0 with none).
    #[must_use]
    pub fn next_index(&self) -> u64 {
        self.ring.back().map_or(0, |(o, _, _, _, _)| o.saturating_add(1))
    }

    /// ⭐ A-F114 U2 — the oldest record index a verdict reads: the newest [`CANON_RECENT_RECORDS`] by INDEX, whatever this
    /// node holds below them (the serve margin), so every node judges one window.
    #[must_use]
    pub fn judge_floor(&self) -> u64 {
        self.next_index().saturating_sub(CANON_RECENT_RECORDS as u64)
    }

    /// The record whose end is `c`, if the judged window holds it.
    #[must_use]
    pub fn ordinal_of_end(&self, c: &Digest4) -> Option<u64> {
        let floor = self.judge_floor();
        self.ring.iter().rev().take_while(|(o, _, _, _, _)| *o >= floor).find(|(_, e, _, _, _)| e == c).map(|(o, _, _, _, _)| *o)
    }

    /// ⭐ A-F118 — does a record this window holds (judged or serve margin) carry exactly these output leaves, in order?
    #[must_use]
    pub fn holds_leaves(&self, leaves: &[Digest4]) -> bool {
        self.leaf_sets.contains_key(&leaves_digest(leaves))
    }

    /// As [`Self::holds_leaves`], for a caller that already holds the list's [`leaves_digest`].
    #[must_use]
    pub fn holds_leaves_digest(&self, d: &[u8; 32]) -> bool {
        self.leaf_sets.contains_key(d)
    }

    fn forget_leaves(&mut self, leaves: &[Digest4]) {
        let d = leaves_digest(leaves);
        if let Some(n) = self.leaf_sets.get_mut(&d) {
            *n -= 1;
            if *n == 0 {
                self.leaf_sets.remove(&d);
            }
        }
    }

    /// ⛔ CANON-FETCH-ARM (lane speed5-b4, 2026-11-27) — the output leaves of the ONE window record that carries `leaf`, in item order,
    /// or `None`. Under the switch a block is one record of at most `RECORD_LEAVES` leaves (one ring entry), and its leaves are note
    /// commitments, distinct across records, so the record that carries one of a record's notes is that record.
    #[must_use]
    pub fn record_leaves_carrying(&self, leaf: &Digest4) -> Option<std::sync::Arc<Vec<Digest4>>> {
        self.ring.iter().find(|(_, _, _, l, _)| l.contains(leaf)).map(|(_, _, _, l, _)| l.clone())
    }

    /// Was `tag` carried by any record of the judged window?
    #[must_use]
    pub fn holds(&self, tag: &[u8; 32]) -> bool {
        let floor = self.judge_floor();
        self.newest.get(tag).is_some_and(|o| *o >= floor)
    }

    /// ⭐ A-F114 U2 — THE JUDGED WINDOW AS ONE VALUE: every judged record's `(index, end, score)`, oldest first. Committed in
    /// the state a joiner stands on (`sync::NullifierSnapshot::canon`), so the 32 mined vouchers vouch it; the tags and
    /// leaves are bound by the chain itself (each record's end is `record_step` of the one before).
    #[must_use]
    pub fn window_digest(&self) -> [u8; 32] {
        let floor = self.judge_floor();
        window_digest_of(self.ring.iter().filter(|(o, _, _, _, _)| *o >= floor).map(|(o, c, _, _, sc)| (*o, *c, *sc)))
    }

    /// Was `tag` carried by a record after `after`, within the window?
    #[must_use]
    pub fn spent_after(&self, tag: &[u8; 32], after: u64) -> bool {
        self.newest.get(tag).is_some_and(|o| *o > after)
    }

    /// Does a record this ring holds carry `tag` (at any ordinal)? What a producer asks of a pad it kept before laying it again.
    #[must_use]
    pub fn holds_tag(&self, tag: &[u8; 32]) -> bool {
        self.newest.contains_key(tag)
    }

    /// The records held, oldest first, with their tags (what the sidecar keeps).
    #[must_use]
    pub fn entries(&self) -> Vec<crate::persist::CanonEntry> {
        self.ring.iter().map(|(o, c, t, l, sc)| (*o, *c, t.as_ref().clone(), l.as_ref().clone(), *sc)).collect()
    }

    /// Up to `count` records from chain index `from` (oldest first): what the wallet follower reads.
    #[must_use]
    pub fn range(&self, from: u64, count: usize) -> Vec<RecentRecord> {
        self.records_from(from, count).cloned().collect()
    }

    /// Borrow the same ordered records when the caller holds this view for the entire
    /// read. No record copies or cached positions survive a rewind, join or restart.
    pub fn records_from(&self, from: u64, count: usize) -> impl Iterator<Item = &RecentRecord> {
        self.ring.iter().filter(move |(o, _, _, _, _)| *o >= from).take(count)
    }

    /// ⭐ B1 — every tag of the records from `from` to the newest held (the open span's earlier records, for its close's span
    /// step). `None` unless every one of them is held. SCALE: at most a span's 15 earlier records, ≤ 3,840 tags.
    #[must_use]
    pub fn span_tags(&self, from: u64) -> Option<Vec<[u8; 32]>> {
        let next = self.next_index();
        if from == next {
            return Some(Vec::new());
        }
        let held: Vec<&RecentRecord> = self.ring.iter().rev().take_while(|(o, _, _, _, _)| *o >= from).collect();
        if held.last().map(|r| r.0) != Some(from) || held.len() as u64 != next - from {
            return None;
        }
        Some(held.iter().rev().flat_map(|(_, _, t, _, _)| t.iter().copied()).collect())
    }

    /// ⭐ A-F114 U3 — drop every record at or above index `from` (a fold rewind): the ring and the tag map both, and a
    /// tag a dropped record carried is re-filed at its newest remaining record if one carries it too.
    pub fn truncate_from(&mut self, from: u64) {
        let mut dropped: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
        while self.ring.back().is_some_and(|(o, _, _, _, _)| *o >= from) {
            if let Some((o, _, tags, leaves, _)) = self.ring.pop_back() {
                self.lroot.remove(&o);
                self.hints.remove(&o);
                self.forget_leaves(&leaves);
                for t in tags.iter() {
                    if self.newest.get(t) == Some(&o) {
                        self.newest.remove(t);
                        dropped.insert(*t);
                    }
                }
            }
        }
        if dropped.is_empty() {
            return;
        }
        for (o, _, tags, _, _) in &self.ring {
            for t in tags.iter() {
                if dropped.contains(t) {
                    self.newest.insert(*t, *o);
                }
            }
        }
    }

    /// The oldest record index the window holds.
    #[must_use]
    pub fn oldest(&self) -> Option<u64> {
        self.ring.front().map(|(o, _, _, _, _)| *o)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.ring.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }
}

/// A tag's lanes as the carrier's circuit reads them: `nf_to_limbs` (Poseidon2 lanes, each < p) as field elements.
#[must_use]
pub fn tag_lanes(tag: &[u8; 32]) -> Lanes {
    // ⭐ PERFECT-CHAIN B4: a canonical digest tag (every epoch tag, decoy and claim tag a lane carries) is its OWN key, so a
    // carrier's in-circuit tag IS its span key (`usdm_agg::epoch_tag`); any other 32 bytes are compressed as before. A key of
    // the second form equal to one of the first needs a Poseidon2 preimage. FORMAT (the chain's T and S).
    if let Some(d) = crate::spend_frontier::cm_bytes_to_root(tag) {
        return to_lanes(&d);
    }
    let d = usdm_decider::nf_sparse_air::nf_to_limbs(tag);
    core::array::from_fn(|i| Fa4::from_u32(d[i] as u32))
}

#[must_use]
pub fn to_lanes(d: &Digest4) -> Lanes {
    core::array::from_fn(|i| Fa4::from_u32(d[i] as u32))
}

/// ⭐ A-F150 (lane eco, 2026-12-08) — THE ROOT A HELD NOTE STATES (`now == end`): `R* = comp(R_empty, W)` over the spend's block
/// window `W` (CERT-SETTLE-CARRY T3). The ONE rule the door compares (`CanonChain::open_window`) and a pad states
/// (`Node::pad_context_base`). MEASURED why (A-F150, bridge proof on b41f7064): T3 moved the door to `R*` while the pads still
/// stated the bare empty root, so every pad of every block was refused and stripped from its record (16,554 refusals on n0): a
/// node told each pad from a payment by the door's own answer. `None` only when the empty window's root does not build.
#[must_use]
pub fn held_root(w: &Lanes) -> Option<Lanes> {
    Some(span_chain::tail_root_star(&span_chain::window_root(&[])?, w))
}

#[must_use]
pub fn of_lanes(l: &Lanes) -> Digest4 {
    core::array::from_fn(|i| u64::from(l[i].as_canonical_u32()))
}

/// A chain value as 32 bytes (eight lanes, each a little-endian u32): the wire form of a record end.
#[must_use]
pub fn digest_bytes(d: &Digest4) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&(d[i] as u32).to_le_bytes());
    }
    out
}

/// The inverse of [`digest_bytes`]; `None` for a lane at or above the field's modulus (one value, one encoding).
#[must_use]
pub fn digest_of_bytes(b: &[u8; 32]) -> Option<Digest4> {
    let mut d = [0u64; 8];
    for i in 0..8 {
        let v = u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().ok()?);
        if Fa4::from_u32(v).as_canonical_u32() != v {
            return None;
        }
        d[i] = u64::from(v);
    }
    Some(d)
}

/// The chain before any record: a domain image, never zero.
#[must_use]
pub fn genesis() -> Digest4 {
    // "CANONCH3" — the span form's own start (B1), so no value of the chunked chain is ever a value of this one
    let dom: Lanes = core::array::from_fn(|i| Fa4::from_u32([0x4341_4E4F, 0x4E43_4833, 0, 0, 0, 0, 0, 1][i]));
    of_lanes(&usdm_agg::absence_ssa::nfs_digest(&[(dom, [Fa4::ZERO; 8], Fa4::ZERO)]))
}

/// ⭐ B1b (plan §20) — THE IDLE GENESIS EPOCH: records `0 .. EPOCH` of every chain are empty (no tag, no leaf), stepped from
/// [`genesis`] the same on every node, so a carrier's first proven claim exists from the chain's first real record on: a spend
/// needs a claim ending at the last closed epoch (the made tail spends from one), and without this a fresh chain could spend
/// nothing until its first 512 records closed. Every node starts its window with these records (`Node` construction), every
/// carrier proves them like any epoch (empty tags: any wallet can), and the fold's first real record is index EPOCH.
/// SCALE: computed once a process (512 record steps and 32 span steps of empty sets); its records leave the window like any.
/// Returns each idle record's `(index, end)`.
pub fn genesis_epoch() -> &'static [(u64, Digest4)] {
    static E: std::sync::OnceLock<Vec<(u64, Digest4)>> = std::sync::OnceLock::new();
    E.get_or_init(|| {
        let mut c = genesis();
        let mut out = Vec::with_capacity(span_chain::EPOCH_FIXED_RECORDS);
        // ⭐ B4b: the idle epoch closes like any (its start genesis, its 511 earlier records empty)
        let ll: Vec<Lanes> = Vec::new();
        let empty_l = span_chain::leaves_root(&ll).expect("an empty record's leaf root");
        let ctx = EpochCtx { start: genesis(), tags: Vec::new(), ls: vec![empty_l; span_chain::EPOCH_FIXED_RECORDS - 1] };
        for i in 0..span_chain::EPOCH_FIXED_RECORDS as u64 {
            c = step_record_at(&c, &[], &[], i, Some(&[]), Some(&ctx)).expect("an idle record steps");
            out.push((i, c));
        }
        out
    })
}

impl CanonRecent {
    /// The window a fresh node starts with: the idle genesis epoch ([`genesis_epoch`]).
    #[must_use]
    pub fn genesis() -> Self {
        let mut w = Self::default();
        for (i, c) in genesis_epoch() {
            w.push(*i, *c, std::sync::Arc::new(Vec::new()), std::sync::Arc::new(Vec::new()), 0);
        }
        w
    }
}

/// The END lane of record `index` (the chain's OWN record count, 0 first — never a node's arrival ordinal nor a record
/// address, which are other coordinate spaces): the carrier's one definition.
pub use usdm_agg::absence_ssa::end_aux;

/// ⭐ A-F114 — THE ONE RECORD SHAPE (2026-11-22). A record is at most one lane's width of tags
/// ([`crate::cover::BLOCK_FIXED_NULLIFIER_COUNT`]) and one DA record's leaves ([`crate::cover::BLOCK_FIXED_NOTE_COUNT`]); a
/// block with more tags than one record holds is laid as more records ([`record_units`]). ⭐ B1: the span form reads a
/// record as two digests whatever it holds (its leaf tree of exactly [`RECORD_LEAVES`], fillers after the real ones, and
/// its tags' digest), so every record has the one shape by construction and a span of [`crate::canon_carrier_core::SPAN`]
/// records carries at most `SPAN × RECORD_TAGS` = 4,096 tags, the sorted tree's bound.
pub const RECORD_TAGS: usize = crate::cover::BLOCK_FIXED_NULLIFIER_COUNT;
pub const RECORD_LEAVES: usize = crate::cover::BLOCK_FIXED_NOTE_COUNT;
// the node's shape and the prover crate's span form must be one shape
const _: () = {
    assert!(RECORD_LEAVES == span_chain::REC_LEAVES, "a record's leaves are the span form's leaf tree");
    assert!(crate::canon_carrier_core::SPAN == span_chain::SPAN_FIXED_RECORDS, "the carrier's span is the span form's");
    assert!(crate::canon_carrier_core::SPAN * RECORD_TAGS <= usdm_agg::sorted_span::SPAN_TAGS_MAX, "a span's tags fit its sorted tree");
};

/// ⭐ A-F114 — THE ONE SHAPE THE SPEND DOOR ADMITS: a wallet's list ([`crate::canon_carrier_core::WALLET_SLOTS`]) over one
/// whole span in the span form. A wrapper of any other shape is refused before its family is built
/// (`absence_u::verify_spend`).
/// ⭐ PERFECT-CHAIN B4b: the EPOCH CHAIN's leaf — a creation walks [`span_chain::TAIL_DEPTH`] levels to an epoch's record-leaf
/// root, and a leaf covers up to [`usdm_agg::epoch_chain::LEAF_EPOCHS`] epochs.
pub const SPEND_SHAPE: usdm_agg::absence_u::Shape =
    (crate::canon_carrier_core::WALLET_SLOTS, 0, span_chain::TAIL_DEPTH, usdm_agg::epoch_chain::LEAF_EPOCHS);
// the door and the payment tree admit ONE shape: the node's derivation and the prover crate's constant must agree
const _: () = {
    let (a, b) = (SPEND_SHAPE, usdm_agg::absence_u::ADMITTED_SPEND_SHAPE);
    assert!(a.0 == b.0 && a.1 == b.1 && a.2 == b.2 && a.3 == b.3, "SPEND_SHAPE must equal absence_u::ADMITTED_SPEND_SHAPE");
};

/// ⭐ A-F114 — A BLOCK'S RECORDS OF THE CHAIN: its admitted tags and one DA record's leaves laid [`RECORD_TAGS`] and
/// [`RECORD_LEAVES`] at a time, so every record has the one shape. At least one record (an idle record still steps the
/// chain); as many as the longer of the two needs. The fold steps each in order and the window holds each.
#[must_use]
pub fn record_units(tags: &[[u8; 32]], leaves: &[Digest4]) -> Vec<(Vec<[u8; 32]>, Vec<Digest4>)> {
    let n = tags.len().div_ceil(RECORD_TAGS).max(leaves.len().div_ceil(RECORD_LEAVES)).max(1);
    (0..n)
        .map(|u| {
            let t = tags.iter().skip(u * RECORD_TAGS).take(RECORD_TAGS).copied().collect();
            let l = leaves.iter().skip(u * RECORD_LEAVES).take(RECORD_LEAVES).copied().collect();
            (t, l)
        })
        .collect()
}

/// Record `index` in the span form: its tags (`tag_lanes`) and its output leaves (`Node::da_block_leaves`), in order. An
/// idle record (no tags, no leaves) still steps the chain: its leaf tree is all fillers and its tags' digest names zero.
#[must_use]
pub fn record(tags: &[[u8; 32]], leaves: &[Digest4], index: u64) -> SpanRecord {
    SpanRecord { index, tags: tags.iter().map(tag_lanes).collect(), leaves: leaves.iter().map(to_lanes).collect() }
}

/// The one spelling of [`CanonRecent::window_digest`].
#[must_use]
pub fn window_digest_of(entries: impl Iterator<Item = (u64, Digest4, u64)>) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("MUSD/canon-window/v1");
    for (o, c, sc) in entries {
        h.update(&o.to_le_bytes());
        h.update(&digest_bytes(&c));
        h.update(&sc.to_le_bytes());
    }
    *h.finalize().as_bytes()
}

/// ⭐ A-F114 U2 — the canonical chain a joiner stands on, committed in its vouched state (`sync::NullifierSnapshot::canon`):
/// the next record index, the end after the newest record, the judged window's digest, and the chain's three record-index
/// counters (decoy batch, bounty, theft), which every node steps with the records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CanonState {
    pub index: u64,
    pub c: [u8; 32],
    pub window: [u8; 32],
    pub seqs: (u64, u64, u64),
    /// ⭐ SC2 — the chain's shard counts for the open epoch and the two after it (`Node::canon_k`).
    pub k: KRing,
    /// ⭐ SOLSTICE SC3b — THE SHARD CHAINS j ≥ 1 this state stands on, as one digest of their `(end, window digest)` in shard order
    /// ([`canon_shards_digest`]; zero at one shard): vouched with the rest, so a joiner checks the list that travels beside it
    /// (`NullifierSnapshot::canon_shards`) before it pulls any shard's window. `serde(default)`, LAST (a fixed 32 B: the state stays
    /// `Copy`).
    #[serde(default)]
    pub shards_digest: [u8; 32],
}

/// ⭐ SC3b — the digest of the shard chains' `(end, window digest)` list (zero for no shard chain: one shard).
#[must_use]
pub fn canon_shards_digest(list: &[([u8; 32], [u8; 32])]) -> [u8; 32] {
    if list.is_empty() {
        return [0u8; 32];
    }
    let mut h = blake3::Hasher::new_derive_key("MUSD/canon-shards/v1");
    for (c, w) in list {
        h.update(c);
        h.update(w);
    }
    *h.finalize().as_bytes()
}

/// ⭐ SOLSTICE SC2b (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md, SC3's shape) — ONE SHARD CHAIN j ≥ 1 (shard 0 is the node's
/// `canon_c` / `canon_recent` / `canon_imt`, unchanged): its end `c` (every node holds every shard's end — a node folding the
/// shard steps it, any other adopts it from the shard's span proof, SC5), and, only where this node CUSTODIES the shard, its judged
/// window and its epoch tree (`None` otherwise: a non-custodian judges none of the shard's tags). Lockstep: every shard steps one
/// record a block at the one `canon_index`.
/// O1-FOOTPRINT-REVIEWED: per custodied shard the window (CANON_RECENT_RECORDS records, ~21 MB) and the epoch tree (2^19 digests,
/// 16 MB) — a constant per shard, at most PARTS_MAX − 1 shards here; a non-custodied shard holds one digest.
#[derive(Default)]
pub struct ShardChain {
    /// ⭐ U1e-d3 (A-F135) — the shard's end where this node HOLDS it (it folds the shard, or once did and follows it by that shard's
    /// own span proofs); `None` where it does not: the shard is followed by the merged state alone (`Succinct::merged`), and no
    /// reader may take an end this node never had (a joiner installs none; a reshard's child of an unheld parent is unheld).
    pub c: Option<Digest4>,
    pub recent: Option<CanonRecent>,
    pub imt: Option<usdm_agg::epoch_imt::EpochImt>,
}

/// ⭐⭐ U1e-d3c — PER-SHARD STATE FOR THE SHARDS A NODE HOLDS, AND NO OTHER: a map by shard index j ≥ 1 beside the width it was
/// made at. A shard this node does not hold has no entry (it is followed by the merged state), so a node's per-shard state is
/// O(held) at every width — never one entry a shard of the chain. SCALE: entries = the shards this node folds or follows by their
/// own proofs (its custody run), a constant share of the width set by custody, never k. Shard 0 lives in the node's own fields.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ShardMap<T> {
    /// the width (k) the map was made at
    pub width: usize,
    map: std::collections::BTreeMap<usize, T>,
}

impl<T> Default for ShardMap<T> {
    fn default() -> Self {
        Self { width: 1, map: std::collections::BTreeMap::new() }
    }
}

impl<T> ShardMap<T> {
    /// An empty map at width `k` (no shard held).
    #[must_use]
    pub fn new(width: usize) -> Self {
        Self { width: width.max(1), map: std::collections::BTreeMap::new() }
    }
    #[must_use]
    pub fn get(&self, j: usize) -> Option<&T> {
        self.map.get(&j)
    }
    pub fn get_mut(&mut self, j: usize) -> Option<&mut T> {
        self.map.get_mut(&j)
    }
    /// Hold shard `j` (1 ≤ j < width; another index is not a shard of this width and is not held).
    pub fn insert(&mut self, j: usize, v: T) {
        if j >= 1 && j < self.width {
            self.map.insert(j, v);
        }
    }
    pub fn remove(&mut self, j: usize) -> Option<T> {
        self.map.remove(&j)
    }
    pub fn iter(&self) -> impl Iterator<Item = (usize, &T)> {
        self.map.iter().map(|(j, v)| (*j, v))
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (usize, &mut T)> {
        self.map.iter_mut().map(|(j, v)| (*j, v))
    }
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.map.values_mut()
    }
    pub fn keys(&self) -> impl Iterator<Item = usize> + '_ {
        self.map.keys().copied()
    }
    /// How many shards are held.
    #[must_use]
    pub fn held(&self) -> usize {
        self.map.len()
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

impl CanonRecent {
    /// ⭐ SC4 — a copy of this window (a split child's: it shares its parent's history), rebuilt by replaying its records.
    #[must_use]
    pub fn copy_of(&self) -> CanonRecent {
        let mut out = CanonRecent::default();
        if let Some(from) = self.oldest() {
            for (i, c, t, l, s) in self.range(from, self.len()) {
                out.push(i, c, t, l, s);
            }
        }
        out
    }
}

/// ⭐ SC4 — the T lanes of a MERGE step at epoch `epoch` (a domain no record's tag digest can equal: a tags digest is a sponge of
/// tags, this a fixed lane pattern under a distinct first lane).
#[must_use]
pub fn merge_t(epoch: u64) -> Lanes {
    usdm_agg::span_merge::merge_t(epoch) // ⭐ U1e-g: the one definition, the reshard proof's
}

/// ⭐ SC4 — a MERGE step: shard `a`'s end absorbs its sibling's end `b` as a record step whose L is `b` and whose T is the merge
/// domain at the step's index (`span_merge::merge_step`, the one definition). A merge reshard combines a shard's children by a
/// balanced TREE of these (`span_merge::reshard_merge_ends`, U1e-g), proven for followers by `span_merge::prove_reshard_tree`.
#[must_use]
pub fn merge_ends(a: &Digest4, b: &Digest4, index: u64) -> Digest4 {
    of_lanes(&usdm_agg::span_merge::merge_step(&to_lanes(a), &to_lanes(b), index))
}

/// ⭐ SC2b — the shard a tag is judged in among `k` shards: its bucket's shard (`shard_imt::shard_of_lane0`, the one shard rule,
/// census S-SHARD-RULE), 0 at one shard. Every tag of a payment is in one bucket (o4), so a payment is judged in one shard.
#[must_use]
pub fn shard_of_tag(tag: &[u8; 32], k: u64) -> usize {
    if k <= 1 {
        return 0;
    }
    let log = 63 - k.next_power_of_two().leading_zeros();
    crate::spend_frontier::cm_bytes_to_root(tag).map_or(0, |l| usdm_agg::shard_imt::shard_of_lane0(l[0], log))
}

/// ⭐ SC2 — the shard counts a chain starts with: one shard for the first three epochs (genesis has no seats to read).
pub const GENESIS_K: KRing = [(0, 1, 0), (1, 1, 0), (2, 1, 0)];

/// ⭐ SC2 / SC8 — the chain's shard-count ring: `(epoch, k, spacing_ms)` for the open epoch and the two after it. `spacing_ms` is the
/// block spacing the epoch targets (`chain_timing::spacing_of(k, seats)` at the snapshot), 0 for a one-part epoch (today's target,
/// `MESH_TARGET_SPACING_MS`, unchanged).
pub type KRing = [(u64, u64, u64); 3];

/// One record of a [`CanonPage`]: its index, its end, its tags, its output leaves (eight lanes each, `digest_bytes`), its
/// block's blue score.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CanonPageRecord {
    pub i: u64,
    pub end: [u8; 32],
    pub tags: Vec<[u8; 32]>,
    pub leaves: Vec<[u8; 32]>,
    pub score: u64,
    /// ⭐ B4b — an epoch close's hint ([`CloseHint`]), `None` on every other record.
    #[serde(default)]
    pub close: Option<CloseHint>,
}

/// ⭐ A-F114 U2 — a run of consecutive records and the end BEFORE its first (genesis before record 0): what a joiner checks
/// link by link. Wire: `CANON_PAGE_TAG ‖ postcard(CanonPage)`; the tag alone is the `notfound`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CanonPage {
    pub prev: [u8; 32],
    pub records: Vec<CanonPageRecord>,
    /// ⭐ SC3b — the shard chain these records are of (0: the one chain). `serde(default)`, LAST.
    #[serde(default)]
    pub shard: u16,
}

/// The answer's tag on the bulk lane (kind [`BULK_REQ_KIND_CANON_PAGE`]).
pub const CANON_PAGE_TAG: &[u8; 8] = b"CANONPGE";
/// ⭐ A-F114 U2 — THE CANONICAL RECORD PULL: `[33][from u64 LE][count u16 LE]` (11 bytes; no marker kind may be 12).
pub const BULK_REQ_KIND_CANON_PAGE: u8 = 33;

#[must_use]
pub fn canon_page_ask(from: u64, count: u16) -> Vec<u8> {
    let mut r = Vec::with_capacity(11);
    r.push(BULK_REQ_KIND_CANON_PAGE);
    r.extend_from_slice(&from.to_le_bytes());
    r.extend_from_slice(&count.to_le_bytes());
    r
}

/// `(from, count)` of a kind-33 ask, by its exact shape.
#[must_use]
pub fn parse_canon_page_ask(req: &[u8]) -> Option<(u64, u16)> {
    parse_canon_page_ask_shard(req).filter(|x| x.2 == 0).map(|(f, c, _)| (f, c))
}

/// ⭐ SC3b — a kind-33 ask with its shard: 11 bytes (shard 0, today's ask) or 13 (`[33][from][count][shard u16 LE]`, shard ≥ 1).
#[must_use]
pub fn parse_canon_page_ask_shard(req: &[u8]) -> Option<(u64, u16, u16)> {
    if !(req.len() == 11 || req.len() == 13) || req[0] != BULK_REQ_KIND_CANON_PAGE {
        return None;
    }
    let shard = if req.len() == 13 { u16::from_le_bytes(req[11..13].try_into().ok()?) } else { 0 };
    if req.len() == 13 && shard == 0 {
        return None; // one encoding: shard 0 is the 11-byte ask
    }
    Some((u64::from_le_bytes(req[1..9].try_into().ok()?), u16::from_le_bytes(req[9..11].try_into().ok()?), shard))
}

/// ⭐ SC3b — a shard j ≥ 1's kind-33 ask.
#[must_use]
pub fn canon_page_ask_shard(from: u64, count: u16, shard: u16) -> Vec<u8> {
    let mut r = canon_page_ask(from, count);
    if shard > 0 {
        r.extend_from_slice(&shard.to_le_bytes());
    }
    r
}

/// A page decoded and checked link by link: each record of the chain's one shape (at most [`RECORD_TAGS`] tags and
/// [`RECORD_LEAVES`] leaves, every lane canonical), consecutive, starting on a span's first record (B1: so every span that
/// closes in the page is whole in it and its span step is re-taken here), and `step_record(prev, record) == end` for each
/// ([`links`], strict). Returns the records with their decoded ends, or `None` for any defect. A forged record that passes
/// needs a Poseidon2 collision. SCALE: one page of at most [`CANON_PAGE_RECORDS`] (checked first) of the constant judged
/// window — the same work at any height.
#[must_use]
pub fn check_canon_page(page: &CanonPage) -> Option<(Digest4, Vec<RecentRecord>)> {
    if page.records.is_empty() || page.records.len() > CANON_PAGE_RECORDS {
        return None;
    }
    if page.records[0].i % crate::canon_carrier_core::SPAN as u64 != 0 {
        return None;
    }
    let prev = digest_of_bytes(&page.prev)?;
    let decode = |r: &CanonPageRecord| -> Option<RecentRecord> {
        if r.tags.len() > RECORD_TAGS || r.leaves.len() > RECORD_LEAVES {
            return None;
        }
        let leaves: Vec<Digest4> = r.leaves.iter().map(digest_of_bytes).collect::<Option<_>>()?;
        Some((r.i, digest_of_bytes(&r.end)?, std::sync::Arc::new(r.tags.clone()), std::sync::Arc::new(leaves), r.score))
    };
    let out: Vec<RecentRecord> = page.records.iter().map(decode).collect::<Option<_>>()?;
    let run: Vec<(u64, Digest4, &[[u8; 32]], &[Digest4])> = out.iter().map(|(i, e, t, l, _)| (*i, *e, t.as_slice(), l.as_slice())).collect();
    let hints: std::collections::HashMap<u64, CloseHint> = page.records.iter().filter_map(|r| r.close.map(|h| (r.i, h))).collect();
    if !links_hinted(Some(prev), &run, true, &hints) {
        return None;
    }
    Some((prev, out))
}

/// ⭐⭐ U1e-d3b — A TAKEN SHARD's WINDOW, ANCHORED AT ITS G-CHECKED END (no shard end or window is vouched, A-F135): consecutive
/// pages pulled UPWARD from the window's floor (a span's first record), each page linked inside itself by its own `prev`
/// (`check_canon_page`) and to the page below by that page's last end; the run is the chain's exactly when the record at the anchor's
/// index carries the anchor's end (`span_merge::state_takes` checked it against the merged G): the records above it step from it,
/// and those below it are linked up to it (a forged one needs a second preimage of the record chain). Never digest-checked, never
/// held by the fold: the shard is installed for the fold only when the pulled top is the fold's own index.
/// SCALE: at most one window (`CANON_RECENT_RECORDS`, a constant) a taken shard while it is pulled, one page (`CANON_PAGE_RECORDS`) a
/// take. AI RESISTANT (a): a chain value and hashes.
#[derive(Clone, Debug)]
pub struct AnchoredFill {
    /// the anchor: the record index whose end G vouched (16·s − 1 for a core taken at span s) and that end
    pub anchor: (u64, Digest4),
    /// the window's first record (a span's first)
    pub floor: u64,
    got: Vec<RecentRecord>,
    hints: std::collections::HashMap<u64, CloseHint>,
}

impl AnchoredFill {
    /// A pull whose window starts at `floor` (taken down to its span's first record) around `anchor`.
    #[must_use]
    pub fn new(anchor: (u64, Digest4), floor: u64) -> Self {
        Self { anchor, floor: span_start(floor.min(anchor.0)), got: Vec::new(), hints: std::collections::HashMap::new() }
    }

    /// The next run to ask, `(from, count)`, up to (not including) record `top`; `None` when held to `top`.
    #[must_use]
    pub fn ask(&self, top: u64) -> Option<(u64, u16)> {
        let from = self.got.last().map_or(self.floor, |r| r.0 + 1);
        (from < top).then(|| (from, u16::try_from((top - from).min(CANON_PAGE_RECORDS as u64)).unwrap_or(u16::MAX)))
    }

    /// Take one page (at most `CANON_PAGE_RECORDS`): it must start where the run stands and link to its top. `false` when refused.
    pub fn take(&mut self, page: &CanonPage) -> bool {
        let Some((prev, recs)) = check_canon_page(page) else { return false };
        let from = self.got.last().map_or(self.floor, |r| r.0 + 1);
        if recs.first().map(|r| r.0) != Some(from) || self.got.last().is_some_and(|r| r.1 != prev) {
            return false;
        }
        // the anchor, once the run reaches it, must be the G-checked end — else the whole run is another chain's: start over
        if recs.iter().any(|r| r.0 == self.anchor.0 && r.1 != self.anchor.1) {
            self.got.clear();
            self.hints.clear();
            return false;
        }
        self.hints.extend(page.records.iter().filter_map(|r| r.close.map(|h| (r.i, h))));
        self.got.extend(recs);
        true
    }

    /// The run's next record index, and whether it reaches past the anchor (so its every end is checked).
    #[must_use]
    pub fn top(&self) -> (u64, bool) {
        let next = self.got.last().map_or(self.floor, |r| r.0 + 1);
        (next, next > self.anchor.0)
    }

    /// The pulled window as a ring (with its closes' hints), once it reaches past the anchor.
    #[must_use]
    pub fn ring(&self) -> Option<CanonRecent> {
        if !self.top().1 {
            return None;
        }
        let mut ring = CanonRecent::default();
        self.got.iter().cloned().for_each(|(i, c, t, l, sc)| ring.push(i, c, t, l, sc));
        self.hints.iter().for_each(|(i, h)| ring.set_hint(*i, *h));
        Some(ring)
    }

    /// The pulled top's end, once past the anchor.
    #[must_use]
    pub fn top_end(&self) -> Option<Digest4> {
        self.top().1.then(|| self.got.last().map(|r| r.1)).flatten()
    }
}

#[derive(Clone, Debug)]
struct PriorWindow {
    rows: std::collections::VecDeque<RecentRecord>,
    hints: std::collections::HashMap<u64, CloseHint>,
}

fn window_page(
    rows: &std::collections::VecDeque<RecentRecord>,
    hints: &std::collections::HashMap<u64, CloseHint>,
    from: u64, count: usize, shard: u16,
) -> Option<CanonPage> {
    let recs: Vec<_> = rows.iter().filter(|r| r.0 >= from).take(count).collect();
    if recs.len() != count || recs.first().map(|r| r.0) != Some(from) {
        return None;
    }
    let prev = if from == 0 {
        Some(genesis())
    } else {
        rows.iter().find(|r| r.0 == from - 1).map(|r| r.1)
    };
    let prev = prev?;
    Some(CanonPage {
        prev: digest_bytes(&prev),
        records: recs
            .iter()
            .map(|(i, c, t, l, sc)| CanonPageRecord {
                i: *i,
                end: digest_bytes(c),
                tags: t.as_ref().clone(),
                leaves: l.iter().map(digest_bytes).collect(),
                score: *sc,
                close: if closes_epoch(*i) { hints.get(i).copied() } else { None },
            })
            .collect(),
        shard,
    })
}

/// ⭐ A-F114 U2 — A JOINER'S PULL OF THE JUDGED WINDOW, checked backward from the vouched end. It holds the records it has,
/// newest end known (`want_top`, the vouched `c` at first), and asks for the run just below them; a page must END at the
/// record below its lowest with exactly that end, and its own `prev` becomes the next end wanted. When the window is whole
/// its `(index, end, score)` digest must be the vouched one, or the pull starts over (scores are bound only by the digest).
/// SCALE: one incoming window and at most one prior ring. AI RESISTANT: (a) — the vouched
/// state (32 mined headers) and a hash chain; a lying server gains a refused page.
#[derive(Clone, Debug)]
pub struct CanonFill {
    // One displaced ring, never served or consulted for a balance. Replaced
    // on the next completed adoption and discarded on restart or mismatch.
    prior: Option<Box<PriorWindow>>,
    pub state: CanonState,
    /// Records held so far, oldest first, contiguous up to `state.index - 1`.
    got: std::collections::VecDeque<RecentRecord>,
    /// The end of the record just below the lowest held (the vouched `c` before any page).
    want_top: Digest4,
    /// ⭐ B4b — the epoch closes' hints the accepted pages carried (each checked with its page), installed with the window
    /// so this node can serve them on (a ring that holds a close's epoch only in part could not compute one).
    hints: std::collections::HashMap<u64, CloseHint>,
}

/// What one page did to a fill.
#[derive(Debug, PartialEq, Eq)]
pub enum FillStep {
    /// Taken; more to pull.
    Progress,
    /// The window is whole and its digest is the vouched one: install these, oldest first.
    Done,
    /// The page does not fit (not the run asked, or a broken link): dropped, the fill unchanged.
    Refused,
    /// The whole window's digest is not the vouched one: the fill starts over.
    Restart,
}

impl CanonFill {
    /// `None` when `state.c` is not a canonical value.
    #[must_use]
    pub fn new(state: CanonState) -> Option<Self> {
        Some(Self { prior: None, want_top: digest_of_bytes(&state.c)?, state, got: std::collections::VecDeque::new(), hints: std::collections::HashMap::new() })
    }

    /// The judged window's first record (what the vouched digest covers).
    fn judged_from(&self) -> u64 {
        self.state.index.saturating_sub(CANON_RECENT_RECORDS as u64)
    }

    /// ⭐ B1 — the first record pulled: the judged window's first, taken down to its span's start, so every page starts on a
    /// span's first record and every span step in it is re-taken ([`check_canon_page`]). At most a span's 15 records more.
    fn need_from(&self) -> u64 {
        span_start(self.judged_from())
    }

    fn low(&self) -> u64 {
        self.got.front().map_or(self.state.index, |r| r.0)
    }

    /// Is the window whole already (a chain with no records, or every record held)?
    #[must_use]
    pub fn whole(&self) -> bool {
        self.low() <= self.need_from()
    }

    /// The run to ask for next: `(from, count)`. ⭐ B1: `from` is a span's first record (the newest page ends at the vouched
    /// tip, mid-span; every page below it is whole spans), so a page never splits a span it closes.
    #[must_use]
    pub fn ask(&self) -> Option<(u64, u16)> {
        let (low, need) = (self.low(), self.need_from());
        if low <= need {
            return None;
        }
        let from = span_start(low.saturating_sub(CANON_PAGE_RECORDS as u64 - crate::canon_carrier_core::SPAN as u64 + 1)).max(need);
        Some((from, u16::try_from(low - from).ok()?))
    }

    /// A peer always supplies the new head. Feed matching older pages
    /// through the identical chain, span, epoch and window checks. A miss
    /// leaves the next network request in place. A digest mismatch restarts
    /// from the certified head without reusing the discarded ring.
    fn take_with_prior(&mut self, page: &CanonPage) -> FillStep {
        let mut step = self.take(page);
        while step == FillStep::Progress {
            let (Some(prior), Some((from, count))) = (self.prior.as_ref(), self.ask()) else { break };
            let Some(local) = window_page(&prior.rows, &prior.hints, from, usize::from(count), 0) else { break };
            if local.records.last().map(|r| r.end) != Some(digest_bytes(&self.want_top)) { break; }
            match self.take(&local) {
                FillStep::Refused => {
                    self.prior = None;
                    break;
                }
                moved => step = moved,
            }
        }
        if matches!(step, FillStep::Done | FillStep::Restart) {
            self.prior = None;
        }
        step
    }

    /// Take one checked page.
    pub fn take(&mut self, page: &CanonPage) -> FillStep {
        let Some((prev, recs)) = check_canon_page(page) else { return FillStep::Refused };
        let Some((from, count)) = self.ask() else { return FillStep::Refused };
        let fits = recs.first().map(|r| r.0) == Some(from)
            && recs.len() == usize::from(count)
            && recs.last().is_some_and(|r| r.0.saturating_add(1) == self.low() && r.1 == self.want_top);
        if !fits {
            return FillStep::Refused;
        }
        for r in recs.into_iter().rev() {
            self.got.push_front(r);
        }
        for r in &page.records {
            if let Some(h) = r.close {
                self.hints.insert(r.i, h);
            }
        }
        self.want_top = prev;
        if !self.whole() {
            return FillStep::Progress;
        }
        // the vouched digest covers the judged window only (B1: the pull reaches down to its span's start)
        let floor = self.judged_from();
        if window_digest_of(self.got.iter().filter(|r| r.0 >= floor).map(|(o, c, _, _, sc)| (*o, *c, *sc))) == self.state.window {
            FillStep::Done
        } else {
            self.got.clear();
            self.hints.clear();
            self.want_top = digest_of_bytes(&self.state.c).unwrap_or(self.want_top);
            FillStep::Restart
        }
    }

    /// ⭐ B4b — the closes' hints the pulled pages carried.
    #[must_use]
    pub fn hints(&self) -> std::collections::HashMap<u64, CloseHint> {
        self.hints.clone()
    }

    /// The records, oldest first (after `Done`).
    #[must_use]
    pub fn into_records(self) -> Vec<RecentRecord> {
        self.got.into_iter().collect()
    }

    fn into_base_records(self) -> Vec<RecentRecord> {
        // After a certified fill, a span-aligned start can cut through the
        // idle epoch. Restore only its deterministic empty rows, never a
        // user's records. A wallet can then prove the first real epoch on
        // a joiner exactly as on a node that started at genesis. The local
        // prefix must link to the checked page and fit the existing serve
        // margin. No new request, change to judge_floor or persistent state.
        let first = self.low();
        if first == self.need_from() && first > 0 && first <= crate::canon_carrier_core::EPOCH as u64
            && self.state.index <= (CANON_RECENT_RECORDS + CANON_SERVE_MARGIN) as u64
            && genesis_epoch().get(first as usize - 1).is_some_and(|(_, end)| *end == self.want_top)
        {
            return CanonRecent::genesis().ring.into_iter().take(first as usize).chain(self.got).collect();
        }
        self.into_records()
    }
}

/// The RECORD step over record `index` (its leaf tree's root and its tags' digest). It is the whole step for a record that
/// does not close a span; a span's last record also takes [`span_step`] ([`step_record`] does both). `None` for more than
/// [`RECORD_LEAVES`] leaves.
#[must_use]
pub fn record_step(c: &Digest4, tags: &[[u8; 32]], leaves: &[Digest4], index: u64) -> Option<Digest4> {
    span_chain::record_step(&to_lanes(c), &record(tags, leaves, index)).map(|l| of_lanes(&l))
}

/// The SPAN step after the record that closes span `span`: `span_tags` is every tag the span's records carry (any order).
/// `None` past the sorted tree's bound.
#[must_use]
pub fn span_step(c: &Digest4, span_tags: &[[u8; 32]], span: u64) -> Option<Digest4> {
    let lanes: Vec<Lanes> = span_tags.iter().map(tag_lanes).collect();
    Some(of_lanes(&span_chain::span_step_of(&to_lanes(c), &span_chain::span_root(&lanes)?, span)))
}

/// Does record `index` close a span?
pub use usdm_agg::span_chain::closes;

/// The first record of the span `index` belongs to.
#[must_use]
pub fn span_start(index: u64) -> u64 {
    index - index % crate::canon_carrier_core::SPAN as u64
}

/// Does record `index` close an epoch?
#[must_use]
pub fn closes_epoch(index: u64) -> bool {
    (index + 1) % span_chain::EPOCH_FIXED_RECORDS as u64 == 0
}

/// The first record of the epoch `index` belongs to.
#[must_use]
pub fn epoch_start(index: u64) -> u64 {
    index - index % span_chain::EPOCH_FIXED_RECORDS as u64
}

/// ⭐ PERFECT-CHAIN B4b (docs/PERFECT-CHAIN-B4-DELEGATION-DEEP-AUDIT-20261123.md) — what an epoch's CLOSE reads besides its
/// own record: the chain value at the epoch's start (the previous close's end, [`genesis`] before epoch 0) and every earlier
/// record of the epoch's tags and leaf root `L_i`. SCALE: one epoch's 511 earlier records (≤ 130,816 tags), a constant.
#[derive(Clone, Debug, Default)]
pub struct EpochCtx {
    pub start: Digest4,
    pub tags: Vec<[u8; 32]>,
    pub ls: Vec<Lanes>,
}

/// ⭐ B4b — an epoch close's two roots and its start, as a page carries them for a joiner whose page does not hold the
/// epoch's start: `E` (the epoch's sorted tag root), `W` (its record-leaf root), and the start value. A close checked by a
/// hint binds its record's contents exactly as one re-stepped from the epoch does: its end is `sponge(start ‖ E ‖ W ‖ c'' ‖
/// aux)` and `c''` comes from the record itself, so a changed tag or leaf needs a second preimage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CloseHint {
    pub start: [u8; 32],
    pub e_root: [u8; 32],
    pub w_root: [u8; 32],
}

/// ⭐ B4b — the EPOCH CLOSE natively, from the record's span-stepped value `c''` and the epoch's two roots:
/// `usdm_agg::epoch_chain::epoch_step_of` (the value the carrier chain `G` takes, so a carrier's end is this record's end).
#[must_use]
pub fn close_of(c_pre: &Digest4, start: &Digest4, e_root: &Lanes, w_root: &Lanes, index: u64) -> Digest4 {
    let e = index / span_chain::EPOCH_FIXED_RECORDS as u64;
    // ⭐ SC6c (a′): every chain closes in the ONE form — at one shard its own close in bucket form, so this chain IS the combined
    // chain a carrier follows (`epoch_chain::close_single` = `combined_close` of one shard)
    of_lanes(&usdm_agg::epoch_chain::close_single(&to_lanes(start), e_root, w_root, &to_lanes(c_pre), e))
}

/// ⭐ B4b — an epoch close's [`CloseHint`] from its context and its own record. `None` past a bound or unless the context
/// holds the epoch's 511 earlier records.
#[must_use]
pub fn close_hint_of(ctx: &EpochCtx, tags: &[[u8; 32]], leaves: &[Digest4]) -> Option<CloseHint> {
    if ctx.ls.len() + 1 != span_chain::EPOCH_FIXED_RECORDS {
        return None;
    }
    let mut all: Vec<Lanes> = ctx.tags.iter().map(tag_lanes).collect();
    all.extend(tags.iter().map(tag_lanes));
    let e_root = usdm_agg::epoch_chain::epoch_root(&all)?;
    let ll: Vec<Lanes> = leaves.iter().map(to_lanes).collect();
    let mut ls = ctx.ls.clone();
    ls.push(span_chain::leaves_root(&ll)?);
    let w_root = span_chain::window_root(&ls)?;
    Some(CloseHint { start: digest_bytes(&ctx.start), e_root: digest_bytes(&of_lanes(&e_root)), w_root: digest_bytes(&of_lanes(&w_root)) })
}

/// ⭐ B4b — [`step_record`] and, at an epoch's last record, its CLOSE: the span step first (its earlier records' tags in
/// `earlier`), then the epoch step over `epoch` (the epoch's start and earlier records) and this record. `None` at an
/// epoch close without its context, or past a bound.
#[must_use]
pub fn step_record_at(c: &Digest4, tags: &[[u8; 32]], leaves: &[Digest4], index: u64, earlier: Option<&[[u8; 32]]>, epoch: Option<&EpochCtx>) -> Option<Digest4> {
    let r = record_step(c, tags, leaves, index)?;
    if !closes(index) {
        return Some(r);
    }
    let mut all = earlier?.to_vec();
    all.extend_from_slice(tags);
    let s = span_step(&r, &all, span_chain::span_of(index))?;
    if !closes_epoch(index) {
        return Some(s);
    }
    let h = close_hint_of(epoch?, tags, leaves)?;
    close_by_hint(&s, &h, index)
}

/// ⭐ SOLSTICE SC6e (a′) — an epoch-closing record's CLOSE PARTS `(I_end, W, c'')`, exactly as [`step_record_at`] computes them
/// (the span-stepped `c''`, the epoch tag tree root and the record-leaf root from its context): what a node folding a shard hands
/// the combined close (`CombinedEpoch::offer`) at the close itself, so the combined chain needs no proof's lag while every node
/// holds every part. `None` off an epoch close or without its context.
#[must_use]
pub fn close_parts(c: &Digest4, tags: &[[u8; 32]], leaves: &[Digest4], index: u64, earlier: Option<&[[u8; 32]]>, epoch: Option<&EpochCtx>) -> Option<(Lanes, Lanes, Lanes)> {
    if !closes_epoch(index) {
        return None;
    }
    let r = record_step(c, tags, leaves, index)?;
    let mut all = earlier?.to_vec();
    all.extend_from_slice(tags);
    let s = span_step(&r, &all, span_chain::span_of(index))?;
    let h = close_hint_of(epoch?, tags, leaves)?;
    Some((to_lanes(&digest_of_bytes(&h.e_root)?), to_lanes(&digest_of_bytes(&h.w_root)?), to_lanes(&s)))
}

/// ⭐ B4b — an epoch close from a [`CloseHint`] (a page whose epoch started before it). `None` for a non-canonical hint.
#[must_use]
pub fn close_by_hint(c_pre: &Digest4, h: &CloseHint, index: u64) -> Option<Digest4> {
    let (start, e, w) = (digest_of_bytes(&h.start)?, digest_of_bytes(&h.e_root)?, digest_of_bytes(&h.w_root)?);
    Some(close_of(c_pre, &start, &to_lanes(&e), &to_lanes(&w), index))
}

/// ⭐ B4b — [`step_record_at`] at an epoch close checked by a hint: the span-stepped `c''` from this record, then the close.
#[must_use]
pub fn step_record_hinted(c: &Digest4, tags: &[[u8; 32]], leaves: &[Digest4], index: u64, earlier: Option<&[[u8; 32]]>, h: &CloseHint) -> Option<Digest4> {
    if !closes_epoch(index) {
        return None;
    }
    let r = record_step(c, tags, leaves, index)?;
    let mut all = earlier?.to_vec();
    all.extend_from_slice(tags);
    let s = span_step(&r, &all, span_chain::span_of(index))?;
    close_by_hint(&s, h, index)
}

/// ⭐ MERGE (A-F139 × B1) — the longest PREFIX of `run` that [`links`] (not strict, from no previous end): its records step one into
/// the next under the chain's whole rule, span and epoch steps included. Monotone in its length (a record's check reads only the
/// records before it), so a binary search over [`links`] finds it. O(n log n) record steps, n ≤ the ring's slots.
#[must_use]
pub fn linked_prefix_len(run: &[(u64, Digest4, &[[u8; 32]], &[Digest4])]) -> usize {
    let (mut lo, mut hi) = (0usize, run.len()); // links(run[..lo]) holds; the answer is in lo..=hi
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if links(None, &run[..mid], false) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// ⭐ MERGE (A-F139 × B1) — where the longest linked SUFFIX of `run` starts (`run.len()` when none): a later start only drops checks
/// (its first record has no previous end, a partial first span or epoch close is its anchor), so a binary search finds it.
#[must_use]
pub fn linked_suffix_start(run: &[(u64, Digest4, &[[u8; 32]], &[Digest4])]) -> usize {
    let (mut lo, mut hi) = (0usize, run.len()); // links(run[hi..]) holds; the answer is in lo..=hi
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if links(None, &run[mid..], false) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

/// ⭐ B1 — DOES A RUN OF CONSECUTIVE RECORDS LINK, end to end? `run` is `(index, end, tags, leaves)` oldest first and `prev`
/// the end before its first (`None`: the first is taken as the anchor). Each record's end must be [`step_record`] of the
/// one before, the span step over the tags of its span's records held in the run. `strict`: a span that closes in the run
/// must START in it (a pulled page, whose first record the fill aligns); otherwise a first partial span's close cannot be
/// re-stepped here and its end becomes the anchor (this node's own ring file, trusted as its checkpoint is). Every link
/// after that anchor is checked in full.
#[must_use]
pub fn links(prev: Option<Digest4>, run: &[(u64, Digest4, &[[u8; 32]], &[Digest4])], strict: bool) -> bool {
    links_hinted(prev, run, strict, &std::collections::HashMap::new())
}

/// ⭐ B4b — [`links`] with the epoch closes' [`CloseHint`]s a page carries (by record index). An epoch whose start is in the
/// run is re-stepped from its own records; a close whose epoch started before the run is checked by its hint, which binds
/// its record exactly as a re-step does ([`CloseHint`]); strict refuses a close with neither.
#[must_use]
pub fn links_hinted(prev: Option<Digest4>, run: &[(u64, Digest4, &[[u8; 32]], &[Digest4])], strict: bool, hints: &std::collections::HashMap<u64, CloseHint>) -> bool {
    let mut p = prev;
    // the tags of the span being gathered, `None` while its start is not in the run
    let mut acc: Option<Vec<[u8; 32]>> = run.first().and_then(|r| (r.0 % crate::canon_carrier_core::SPAN as u64 == 0).then(Vec::new));
    // the epoch being gathered, `None` while its start (and the end before it) is not in the run
    let mut ep: Option<EpochCtx> = None;
    for (k, (i, end, tags, leaves)) in run.iter().enumerate() {
        if k > 0 && *i != run[k - 1].0 + 1 {
            return false;
        }
        if *i % crate::canon_carrier_core::SPAN as u64 == 0 {
            acc = Some(Vec::new());
        }
        if *i % span_chain::EPOCH_FIXED_RECORDS as u64 == 0 {
            ep = p.map(|start| EpochCtx { start, tags: Vec::new(), ls: Vec::new() });
        }
        if let Some(pv) = p {
            let stepped = if closes_epoch(*i) && ep.is_none() {
                hints.get(i).and_then(|h| step_record_hinted(&pv, tags, leaves, *i, acc.as_deref(), h))
            } else {
                step_record_at(&pv, tags, leaves, *i, acc.as_deref(), ep.as_ref())
            };
            match stepped {
                Some(e) if e == *end => {}
                Some(_) => return false,
                None if strict || !closes(*i) => return false,
                None => {} // a first partial span's or epoch's close: its end is the anchor
            }
        }
        if let Some(a) = acc.as_mut() {
            a.extend_from_slice(tags);
        }
        if let Some(e) = ep.as_mut() {
            e.tags.extend_from_slice(tags);
            let ll: Vec<Lanes> = leaves.iter().map(to_lanes).collect();
            match span_chain::leaves_root(&ll) {
                Some(l) => e.ls.push(l),
                None => return false,
            }
        }
        if closes_epoch(*i) {
            ep = None;
        }
        p = Some(*end);
    }
    true
}


/// ⭐ PERFECT-CHAIN B4 layer 7 / ⭐⭐ SOLSTICE U1 — the entry word β a published tag names: its lane 0 IS the spent note's KEY WORD
/// (`whir_rec_block::key_word_of`: the 13-bit bucket on top, 11 refining opening bits below; the gate's canonical split), a value
/// below 2^24, else `None` (no gate publishes another form). The carrier's entry states the same word.
#[must_use]
pub fn tag_bucket(tag: &[u8; 32]) -> Option<Fa4> {
    let l0 = crate::spend_frontier::cm_bytes_to_root(tag)?[0];
    (l0 < 1 << usdm_decider::whir_rec_block::KEY_WORD_BITS).then(|| Fa4::from_u64(l0))
}

/// ⭐ A-F213F TWO-PHASE SEND (lane eco, 2026-12-07; docs/AF213-FOLD-OFF-LOCK-DEEP-AUDIT-20261206.md §A-F213f read 11) — one spend
/// leg's absence check SPLIT AT THE RUNTIME LOCK. [`crate::node::Node::canon_absence_gather`] reads what this node's window says
/// of the leg (the carry door, the window refusals, the carrier's end index, the open window's root `r`, the tag's word `beta`)
/// under the lock, in a few lookups; [`AbsenceGather::refusal`] runs the one expensive step, the wrapper's `verify_spend`, a
/// function of the proof bytes and those values alone, with no lock. Borrowed: Bitcoin Core's script cache (the expensive check
/// outside `cs_main`, the cheap consistency check inside) and geth's txpool (stateless validation, then the stateful re-check on
/// insert); the tree's own precedent is the block pre-verifier (node_runtime.rs). The one-call form
/// [`crate::node::Node::canon_absence_refusal_at`] is exactly gather then verify, so the fold, the gossip door and the send door
/// answer one rule. After a year of reorgs, restarts and joins: nothing accumulates (a gather is one leg's few lanes, dropped with
/// its call); what can disagree is the window between a gather and its accept, and the send door gathers again under the lock
/// before it accepts and judges afresh when anything moved (`SendGather::same_inputs`).
/// AI RESISTANCE: (a) — the verify is the same proof check every node runs; a lying prover's wrapper fails it in either phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbsenceGather {
    /// The node's window (or the carry door, judged under the lock) refuses the leg.
    Refused(&'static str),
    /// The check holds with no proof left to verify: no ring holds the tag's shard here, or the carry door admitted the leg.
    Holds,
    /// The wrapper's verify, owed: pure in these values and the leg's own proof bytes.
    Verify { leaf: Lanes, end: Lanes, r: Lanes, beta: Fa4 },
}

impl AbsenceGather {
    /// The leg's verdict from its gather: `None` when it holds, else why it refuses. `proof` is the leg's own wrapper bytes
    /// (`w.proof`). PURE: it reads no node state, so the send door runs it with the runtime lock released.
    #[must_use]
    pub fn refusal(&self, proof: &[u8]) -> Option<&'static str> {
        match self {
            Self::Refused(why) => Some(why),
            Self::Holds => None,
            Self::Verify { leaf, end, r, beta } => (!usdm_agg::absence_u::verify_spend(proof, SPEND_SHAPE, leaf, end, r, *beta))
                .then_some("the spend's absence proof does not show its note made in this chain and its epoch tags unspent to its end"),
        }
    }
}

impl crate::node::Node {
    /// ⭐ A-F114 2c — THE ONE DOOR every "is this nullifier unspent" reader asks (the audit's shared site): `None` when the
    /// spend wrapper `w.proof` shows the note behind `leaf_commit` (the spend's own member tuple) made in a record of this chain
    /// and `nf` a tag of no record from its making to `w.end`, `w.end` is a record end this node's window holds, and `nf` is a
    /// tag of no record after it; otherwise the reason it refuses. It names no record, no position, no list.
    /// §9.6: (1) PoW — the tx's own; (2) the wrapper by `usdm_agg::absence_u::verify_spend` (the universal family: every
    /// node below verified in circuit, one claim, one proof size at any depth);
    /// (3) value — none created here; (4) replay — the window's tags refuse a spend after `end`, the carrier every one before;
    /// (5) work — one SSA verify and one map lookup; (6) parity — the set's `holds` answers the same question for the same
    /// nullifier; (7) scale — a constant per nullifier, nothing per height; (8) (a) a proof every node checks, and a lying
    /// prover is refused by the carrier's and the wrapper's own pins (a1-a8, w1).
    pub fn canon_absence_refusal(
        &self,
        nf: &[u8; 32],
        leaf_commit: &Digest4,
        stated_epoch: u64,
        w: &crate::nf_sparse::CanonAbsence,
    ) -> Option<&'static str> {
        self.canon_absence_refusal_at(nf, leaf_commit, stated_epoch, w, None)
    }

    /// [`Self::canon_absence_refusal`] with the block that CARRIES the spend (`carrier`, at the fold) or none (the pool: this node's
    /// selected tip stands in): the spend's window anchor X0 must lie in that block's past, and its window is rebuilt APPLIED at the fold,
    /// optimistic in the pool (CERT-SETTLE-CARRY T3).
    pub fn canon_absence_refusal_at(
        &self,
        nf: &[u8; 32],
        leaf_commit: &Digest4,
        stated_epoch: u64,
        w: &crate::nf_sparse::CanonAbsence,
        carrier: Option<&crate::block::BlockId>,
    ) -> Option<&'static str> {
        self.canon_absence_gather_at(nf, leaf_commit, stated_epoch, w, carrier).refusal(&w.proof)
    }

    /// ⭐ A-F213F — [`Self::canon_absence_gather_at`] for the pool (no carrying block), the send door's read half.
    #[must_use]
    pub fn canon_absence_gather(
        &self,
        nf: &[u8; 32],
        leaf_commit: &Digest4,
        stated_epoch: u64,
        w: &crate::nf_sparse::CanonAbsence,
    ) -> AbsenceGather {
        self.canon_absence_gather_at(nf, leaf_commit, stated_epoch, w, None)
    }

    /// ⭐ A-F213F — the READ half of [`Self::canon_absence_refusal_at`]: the carry door (a pre-Solstice end, judged here whole: it
    /// is rare and reads the bridge's frozen state), every refusal that reads this node's window, in the order the whole check
    /// made them, and the four public inputs of the absence proof's verify. A few lookups; the proof's verify (the costly step)
    /// runs from what this returns with no node state at all ([`AbsenceGather::refusal`]). One source of truth: the whole check IS
    /// this gather plus that verify, so the two can never disagree.
    #[must_use]
    pub fn canon_absence_gather_at(
        &self,
        nf: &[u8; 32],
        leaf_commit: &Digest4,
        stated_epoch: u64,
        w: &crate::nf_sparse::CanonAbsence,
        carrier: Option<&crate::block::BlockId>,
    ) -> AbsenceGather {
        // ⭐ SH5-CARRY (A-F169): an absence object that ends at the bridge chain's final end is a CARRY of a pre-Solstice note,
        // judged by the bridge's own door, frozen ([`Self::carry_refusal`]); no Solstice record end can equal that value. An
        // all-zero end is never a carry (a defaulted field names no chain): it falls through to the Solstice door, which refuses it.
        let zero_end: Digest4 = [0u64; 8];
        if w.end != zero_end && self.pre_solstice_end.is_some_and(|e| e != zero_end && e == w.end) {
            return self.carry_refusal(leaf_commit, w, &w.end).map_or(AbsenceGather::Holds, AbsenceGather::Refused);
        }
        if let Some(why) = self.canon_absence_window_refusal_at(nf, stated_epoch, w, carrier) {
            return AbsenceGather::Refused(why);
        }
        // ⭐ B4: the wrapper states `(lc, end, R)`; the tag is the spend gate's (verified at the carrier's own door)
        // (the window checks above read these three; each is re-read here and REFUSES when absent — `Holds` is the accept)
        // ⛔ SC6 F1: the SAME ring the window judged — the tag's shard's — and the same carrier end (combined at k > 1)
        let Some(ring) = self.shard_recent(self.tag_shard(nf)) else { return AbsenceGather::Holds };
        let Some(t) = self.carrier_end_index(ring, &w.end) else {
            return AbsenceGather::Refused("the spend's chain end is not a record end this node's window holds");
        };
        let r = match self.open_window(t, w, carrier) {
            Ok(r) => r,
            Err(why) => return AbsenceGather::Refused(why),
        };
        // ⭐ B4 layer 7 / U1: the carrier's entry word is the key word the gate published the tag with (lane 0 itself)
        let Some(beta) = tag_bucket(nf) else {
            return AbsenceGather::Refused("the spend's tag is not in a bucket's form");
        };
        AbsenceGather::Verify { leaf: to_lanes(leaf_commit), end: to_lanes(&w.end), r, beta }
    }

    /// ⭐ SH5-CARRY (A-F169, lane o1 2026-11-30; docs/SOLSTICE-HANDOFF-RESUME-DEEP-AUDIT-20261130.md) — THE CARRY DOOR. A note made
    /// before the Solstice handoff is no leaf of the Solstice chain, so no Solstice wrapper can show it made, and no node holds the
    /// pre-handoff spent set. It crosses ONCE (BORROWED: zcashd kept the Sprout verifier after Sapling): its owner's wallet proved, on
    /// the bridge release, the bridge's own spend wrapper at the bridge chain's final end `end` (a carry kit), and this door checks it
    /// with the bridge's crates frozen (`bridge_carry_v76::wrapper_holds`). The absence object names the note's BRIDGE nullifier in
    /// `window_of` (a carry has no window anchor); `leaf_commit` is the leg's own (`P(P(leaf, nf), lc_blind)`, the same form in both
    /// releases), so the bridge proof and this release's validity carrier speak of one note, and the bridge proof binds the public
    /// nullifier as its binder. A nullifier already in the carried set is refused (the fold adds it when it applies the carry).
    /// §9.6: (1) PoW — the carrying block's; (2) the bridge's wrapper by its own frozen verifier; (3) no value is created here — the
    /// leg's validity carrier conserves the note's value into its outputs; (4) replay — the carried set (closed at H); (5) work — one
    /// frozen SSA verify and one set lookup; (6) parity — the bridge door's `verify_spend` call verbatim; a payment (tree form) cannot
    /// carry (its pool door refuses an end of E); (7) scale — one constant per carry, the set closed at H; (8) (a) a proof every node
    /// checks; a lying prover meets the frozen door's own refusals (`bridge_carry_v76` pin c1: another end, nullifier, leaf
    /// commitment or one flipped byte is refused).
    #[must_use]
    pub fn carry_refusal(&self, leaf_commit: &Digest4, w: &crate::nf_sparse::CanonAbsence, end: &Digest4) -> Option<&'static str> {
        let nf = w.window_of;
        if nf == [0u8; 32] {
            return Some("a carry names no bridge nullifier"); // a defaulted field binds no note
        }
        if self.carried_nfs.contains(&nf) {
            return Some("this pre-Solstice note was carried already");
        }
        let Some(binder) = crate::spend_frontier::cm_bytes_to_root(&nf) else {
            return Some("the carry's bridge nullifier is not a canonical digest");
        };
        if !bridge_carry_v76::wrapper_holds(&w.proof, &nf, &binder, leaf_commit, end) {
            return Some("the carry's bridge proof does not show its note made before the handoff and unspent to the bridge's end");
        }
        None
    }

    /// ⭐ SOLSTICE SC6e (a′) — THE RECORD INDEX A CARRIER'S END NAMES: a record end of the TAG shard's own ring (a carrier on
    /// that shard's chain: sound alone for a note made on it — absence and making both there; at one shard it is the combined
    /// chain), or a COMBINED close the node holds (`CombinedEpoch::ends`: an epoch's last record; a note made on another shard).
    /// `None` when neither holds it.
    pub fn carrier_end_index(&self, ring: &CanonRecent, end: &Digest4) -> Option<u64> {
        if let Some(t) = ring.ordinal_of_end(end) {
            return Some(t);
        }
        let want: [u32; 8] = core::array::from_fn(|i| p3_field::PrimeField32::as_canonical_u32(&to_lanes(end)[i]));
        let ep = crate::canon_carrier_core::EPOCH as u64;
        self.combined.ends.iter().find(|(_, c)| *c == want).map(|(e, _)| (e + 1) * ep - 1)
    }

    /// ⭐ SOLSTICE SC7 — THE SPEND'S OPEN WINDOW: the records after the carrier's end `t` up to the spend's newest `now`, and the
    /// root `R` the spend states over their leaf roots. A held note states `now = end` (the empty window, B7 L1) — at k > 1 a
    /// combined close no shard ring holds, so it is the carrier's end itself. A note MADE in the open epoch walks to its making
    /// shard's window, so `now` and `R` are looked for on every shard ring this node holds (lockstep: one record index for all, so
    /// `t` is every shard's); every node holds every shard while parts travel to every node. Returns `R`, or why it refuses.
    /// ⭐ CERT-SETTLE-CARRY T3: the root returned and compared is `R* = comp(R, W(X0))` (`span_chain::tail_root_star`), `W` the spend's
    /// window anchor's unfolded window ([`Self::spend_window_root`]: optimistic in the pool, APPLIED at the fold with `carrier`).
    pub fn open_window(&self, t: u64, w: &crate::nf_sparse::CanonAbsence, carrier: Option<&crate::block::BlockId>) -> Result<Lanes, &'static str> {
        let wroot = self.spend_window_root(w, carrier)?;
        let star = |r: &Lanes| span_chain::tail_root_star(r, &wroot);
        if w.now == w.end {
            let r = held_root(&wroot).ok_or("the empty window's root does not build")?;
            return if of_lanes(&r) == w.r { Ok(r) } else { Err("the spend's window root is not this node's for its records") };
        }
        // ⭐ U1e-d3c: shard 0 and every shard ring this node holds (O(held))
        let held: Vec<usize> = std::iter::once(0).chain(self.canon_shards.keys()).collect();
        let mut seen = false;
        for j in held {
            let Some(ring) = self.shard_recent(j) else { continue };
            let Some(tn) = ring.ordinal_of_end(&w.now) else { continue };
            seen = true;
            let Some(r) = ring.window_root(t, tn) else {
                return Err("the spend's newest record is not within one epoch after its carrier's end");
            };
            let r = star(&r);
            if of_lanes(&r) == w.r {
                return Ok(r);
            }
        }
        Err(if seen { "the spend's window root is not this node's for its records" } else { "the spend's newest record is not a record end this node's window holds" })
    }

    /// ⛔⛔ WINDOW-ANY-TIP (lane o1, 2026-12-01) — may a block with `parents` carry `tx`? Every window block X0 its wrappers state is
    /// one of the parents or in their past (the fold's rule, [`Self::spend_window_root`] with the carrying block: the block's past is
    /// its parents' past and themselves). A spend naming the empty window (X0 all-zero) needs nothing. The template's filter: a spend
    /// the pool admitted for another tip stays pooled until a block whose parents hold its X0 lays it. SCALE: one past query a wrapper
    /// a parent (a block has a few parents, a spend one wrapper).
    #[must_use]
    pub fn template_holds_window_of(&self, tx: &crate::mempool::PqTx, parents: &[crate::block::BlockId]) -> bool {
        let ws = tx.nullifier_absence.first().map(crate::nf_sparse::canon_wrappers).unwrap_or_default();
        ws.iter().all(|w| self.parents_hold_anchor(&w.window_of, parents))
    }

    /// ⛔ PAD-ANCHOR-IN-PAST (lane o1, 2026-12-01) — THE ONE RULE for every window anchor a block states (a payment's, a pad's, any after
    /// a parent rebind): the all-zero anchor names the empty window; any other is one of `parents` or in their past (the fold's rule,
    /// [`Self::spend_window_root`] with the carrying block). SCALE: one past query a parent.
    /// ⛔⛔ ANCHOR-STILL-BUILDS (lane o1, 2026-12-01) — is the anchor `x0` young enough that its window will still BUILD when a block laid
    /// on `at_score` folds? A window block's outputs come from its body (`locks.rs block_payment_outputs`), and `strip_below` drops
    /// bodies with proofs `WHOLE_KEEP` levels under the lower of tip and fold (node.rs, the strip cut), so an anchor more than about
    /// WHOLE_KEEP − CERT_WINDOW_LEVELS − RECORD_FOLD_DEPTH levels older than its carrying block is refused at that block's fold ("the
    /// spend's window is not one this node can build"). MEASURED why (Solstice run 16, 6aadb338): folds 84-85 refused 7 items so on both
    /// nodes; the pads' statement ring holds anchors from the run's first sends (blue score ~20). Used where an anchor is CHOSEN (a pad's
    /// drawn statement) and where a spend is ADMITTED (the pool, `spend_window_root` without a carrier, a retryable refusal the wallet
    /// re-proves from), never at the fold, whose rule is unchanged. `ANCHOR_MAX_AGE` is half of `WHOLE_KEEP`: a margin of 26 levels for a
    /// lagging fold. The all-zero anchor (the empty window) is always young. SCALE: one DAG read.
    #[must_use]
    pub fn anchor_young_enough(&self, x0: &[u8; 32], at_score: u64) -> bool {
        if *x0 == [0u8; 32] {
            return true;
        }
        self.dag().get(&crate::hash::Hash32(*x0)).is_some_and(|n| n.blue_score.saturating_add(ANCHOR_MAX_AGE) >= at_score)
    }

    #[must_use]
    pub fn parents_hold_anchor(&self, x0: &[u8; 32], parents: &[crate::block::BlockId]) -> bool {
        if *x0 == [0u8; 32] {
            return true;
        }
        let x0 = crate::hash::Hash32(*x0);
        parents.iter().any(|p| *p == x0 || self.dag().which_in_past_of(p, &[x0]).contains(&x0))
    }

    /// ⭐ CERT-SETTLE-CARRY T3 — the spend's window root `W(X0)`: the empty window when it names none (X0 all-zero); otherwise X0 must lie
    /// in the past of `carrier` (the block carrying the spend: GHOSTDAG folds that past first, so every window block's payments are decided
    /// before the spend) or, in the pool, of this node's selected tip; and the window is rebuilt from the blocks this node holds —
    /// APPLIED at the fold (an output no canonical record carries is dead: its payment lost), optimistic in the pool.
    fn spend_window_root(&self, w: &crate::nf_sparse::CanonAbsence, carrier: Option<&crate::block::BlockId>) -> Result<Lanes, &'static str> {
        if w.window_of == [0u8; 32] {
            return span_chain::block_window_root(&[]).ok_or("the empty window's root does not build");
        }
        let x0 = crate::hash::Hash32(w.window_of);
        match carrier {
            // the fold: X0 in the past of the block that carries the spend (consensus, unchanged)
            Some(b) => {
                if *b != x0 && !self.dag().which_in_past_of(b, &[x0]).contains(&x0) {
                    return Err("the spend's window block is not in the past of the block that carries it");
                }
            }
            // ⛔⛔ WINDOW-ANY-TIP (lane o1, 2026-12-01; docs/UX-A-PLUS-DEEP-AUDIT-20261201.md UX-7) — THE POOL ADMITS A SPEND WHOSE X0 IS IN
            // THE PAST OF ANY CURRENT TIP: the next template merges every tip (`Dag::template_parents_whole`), so a block can carry it.
            // BORROWED: Bitcoin's mempool and Kaspa's — a transaction is valid for a template whose parents' past holds its inputs, not
            // for one chain's tip. MEASURED why (Solstice run 12, 82c79da5): the payee's send was refused "the spend's window block is
            // not in the past of the block that carries it" — its X0 came from node 1's served window, and ~27 s later node 1's
            // SELECTED tip was the peer's concurrent block, which had not merged X0 yet — 53 s lost, then resent. Policy only: the fold
            // still judges X0 against the carrying block, and a template lays only spends whose X0 its parents hold
            // (`Node::template_holds_window_of`). SCALE: one past query per current tip (a DAG holds a few), as before one.
            None => {
                let tips = self.dag().tips();
                if tips.is_empty() {
                    return Err("no tip to judge a spend's window against");
                }
                // ⛔ ANCHOR-STILL-BUILDS: the pool admits a spend only while its anchor will still build at its block's fold (a refusal
                // its wallet meets at submit, retryable, and re-proves from with a fresh anchor), never one doomed at the fold
                let tip_score = self.selected_tip().and_then(|t| self.dag().get(&t)).map_or(0, |n| n.blue_score);
                if !self.anchor_young_enough(&w.window_of, tip_score.saturating_add(1)) {
                    return Err("the spend's window block is too old to build at its block's fold: its wallet proves it again");
                }
                if !tips.iter().any(|t| *t == x0 || self.dag().which_in_past_of(t, &[x0]).contains(&x0)) {
                    return Err("the spend's window block is not in the past of any tip this node holds");
                }
            }
        }
        let rows = self.cert_window_rows(&x0, carrier.is_some()).ok_or("the spend's window is not one this node can build")?;
        span_chain::block_window_root(&rows).ok_or("the spend's window does not build")
    }

    /// ⭐ PERFECT-CHAIN B4 — EVERY CHECK OF [`Self::canon_absence_refusal`] BUT THE WRAPPER'S PROOF, for a spend whose wrapper
    /// was verified elsewhere (a tree-form payment's, inside the block's root, `agg_root`): THE EPOCH JOIN first — the
    /// wrapper's epoch is the epoch the spend's tag was proven for (`stated_epoch`: the send's carrier's, an object leg's
    /// own field, a block's ledger epoch), or a tag of epoch X lands in a record of epoch Y and its note spends again at a
    /// later epoch (audit E1) — then the end, the epoch it opens, strict landing, the open window's root and the window's
    /// tags. Every reader of "is this note unspent" reaches it through one of the two (S-EPOCH-JOIN).
    pub fn canon_absence_window_refusal(&self, nf: &[u8; 32], stated_epoch: u64, w: &crate::nf_sparse::CanonAbsence) -> Option<&'static str> {
        self.canon_absence_window_refusal_at(nf, stated_epoch, w, None)
    }

    /// ⭐ WINDOW-LOSS-CENSUS (lane o1, 2026-11-30; a diagnosis of A-F173) — for a tree-form payment that lost at its fold with "the
    /// spend's window root is not this node's for its records": the window it states (its blocks, their published outputs, and how
    /// many of those outputs no canonical record this node holds carries — the ones the APPLIED window counts dead), and whether the
    /// same spend's window root built OPTIMISTICALLY (the pool's way, every output alive) and APPLIED (the fold's way, with the
    /// carrying block) each equal the root the spend states. MEASURED why (Solstice run 7, 37d004a6): the first fold loss of the run
    /// (node 1, fold 44, no revocation before it) named this reason, so the cascade of earlier revocations does not explain it.
    /// DIGITAL-CASH-PRIVACY-REVIEWED: counts and two verdicts; no tag, cm, block id, amount or owner.
    #[must_use]
    pub fn window_loss_census(&self, nf: &[u8; 32], w: &crate::nf_sparse::CanonAbsence, carrier: Option<&crate::block::BlockId>) -> String {
        let Some(ring) = self.shard_recent(self.tag_shard(nf)) else { return "no ring for the tag's shard".to_string() };
        let Some(t) = self.carrier_end_index(ring, &w.end) else { return "the carrier's end is not held".to_string() };
        let (blocks, no, nd) = if w.window_of == [0u8; 32] {
            ("none (an empty window)".to_string(), 0usize, 0usize)
        } else {
            match self.cert_window_blocks(&crate::hash::Hash32(w.window_of)) {
                Some(bl) => {
                    let n = bl.len();
                    let outs: Vec<crate::spend_frontier::Digest4> = bl.into_iter().flat_map(|(_, o)| o).collect();
                    let dead = outs.iter().filter(|o| !self.output_recorded(o)).count();
                    (n.to_string(), outs.len(), dead)
                }
                None => ("unbuildable here".to_string(), 0, 0),
            }
        };
        let opt = self.open_window(t, w, None).is_ok();
        let app = self.open_window(t, w, carrier).is_ok();
        // A-F310 diagnostic: where the stated ends sit against this ring (public ordinals and the epoch only, no tag or cm)
        let now_at = ring.ordinal_of_end(&w.now);
        let ep = crate::canon_carrier_core::EPOCH as u64;
        format!(
            "window blocks {blocks}, their published outputs {no}, of them in no canonical record held here {nd}; the stated root equals the optimistic one: {opt}, the applied one: {app}; ring floor {} next {} fold index {}, carrier end at {t}, newest record at {now_at:?}, stated epoch {} (open {})",
            ring.judge_floor(),
            ring.next_index(),
            self.canon_index,
            w.epoch,
            self.canon_index / ep
        )
    }

    /// [`Self::canon_absence_window_refusal`] with the block carrying the spend (the fold's), for its window anchor (T3).
    pub fn canon_absence_window_refusal_at(&self, nf: &[u8; 32], stated_epoch: u64, w: &crate::nf_sparse::CanonAbsence, carrier: Option<&crate::block::BlockId>) -> Option<&'static str> {
        // ⭐ SC3b: judged in the tag's OWN shard's window; a shard this node does not keep refuses nothing here (the pool door's
        // soft admission; that shard's custodians fold it and its span proof carries the verdict, SC5)
        let Some(ring) = self.shard_recent(self.tag_shard(nf)) else { return None };
        if w.epoch != stated_epoch {
            return Some("the spend's wrapper is for another epoch than the one its tag was proven for");
        }
        let Some(t) = self.carrier_end_index(ring, &w.end) else {
            return Some("the carrier's chain end is not a record end this node's window holds: extend it to a recent record");
        };
        // ⭐ PERFECT-CHAIN B4 (design 1′) — THE SPEND'S EPOCH is the one it states, the one its carrier's end opens (a carrier
        // proves whole epochs), and it lands IN it: its one tag `nf` (the lane tag, `τ_e`) is then a tag of that epoch's
        // record, so a later spend of the note at a later epoch cannot prove it absent there, and one stated at the same
        // epoch meets it in this window. A spend whose epoch closed before it landed is refused here; its wallet re-proves.
        let ep = crate::canon_carrier_core::EPOCH as u64;
        if (t + 1) % ep != 0 || (t + 1) / ep != w.epoch {
            return Some("the spend's stated epoch is not the one its carrier's end opens");
        }
        if ring.next_index() >= (w.epoch + 1) * ep {
            return Some("the spend's epoch has closed: its wallet re-proves it at the open epoch");
        }
        // ⭐ B1b — the open epoch's window: the records after the carrier's end up to the spend's newest one, by THIS node's
        // window, and its root must be the one the spend states (a note made there proves its creation by a walk to it)
        // ⭐ SC7: on the MAKING shard's ring (`open_window`), the absence below on the tag shard's
        if let Err(why) = self.open_window(t, w, carrier) {
            return Some(why);
        }
        if ring.spent_after(nf, t) {
            return Some("the spend's epoch tag is a tag of a record after the carrier's end: already spent");
        }
        None
    }

}

impl crate::node::Node {
    /// ⛔ A-F310 (lane speed5-tests, 2026-12-10) — IS ANY OF THESE TAGS ALREADY CARRIED BY A CANONICAL RECORD THIS NODE HOLDS? The one
    /// decider of "a kept pad was recorded already": `lay_pads` retires such a pad instead of laying it again. Each tag is read in its
    /// own shard's ring (the fold's rule, `tag_shard`); a shard this node does not keep decides nothing here.
    /// MEASURED why (netsim ui-live-coin-swaps c927bcdaa): after a 67-record fold reorg and a certified re-anchor, the producer's pool
    /// still held pads whose tags the adopted canonical ring already carried; a pad leaves the kept set only when it leaves the pool,
    /// at its epoch's close or after `PAD_KEEP_MS`, so every block it laid from fold 81 to 118 lost all 31 of its pads at the fold
    /// ("the spend's epoch tag is a tag of a record after the carrier's end: already spent"), 3,516 losses, and the simulation's pace
    /// fell from 9.2× to 4.8×.
    /// LONG-TERM: a read of the bounded rings; nothing is stored. SCALE: one hash lookup a tag, at most one template's pads × 8.
    /// AI RESISTANT (b): code — a pad moves no value; the fold's own judge refuses a re-laid tag whatever this answers.
    #[must_use]
    pub fn canon_holds_any_tag(&self, tags: &[crate::hash::Hash32]) -> bool {
        tags.iter().any(|t| self.shard_recent(self.tag_shard(&t.0)).is_some_and(|ring| ring.holds_tag(&t.0)))
    }

    /// ⭐ A-F114 2c — ONE TAG AT THE FOLD under the constant chain (`CANON_LIVE`): `Some(true)` = spent (its item loses),
    /// `Some(false)` = unspent. Called right before the record takes its position, so the window holds exactly the records
    /// before it in canonical order, the same on every node.
    /// * a stated spend's nullifier (`lc` = its own tuple's leaf commitment): its wrapper decides (`canon_absence_refusal`);
    /// * a class object's burned note (`object_tag`): FAIL-CLOSED until objects carry wrappers (audit, phase 4 list);
    /// * every other tag (`tag1`, cover): refused only when a record of the window carries it — `tag1`'s uniqueness beyond
    ///   the window is its owner's devices' own check (the audit's (iv): only the `slot_key` holder can claim).
    pub fn canon_tag_spent(
        &self,
        t: &[u8; 32],
        // a note leg's cross-bind and ⭐ B4 the epoch its tag was proven for (a stated row's block epoch, an object leg's own)
        lc: Option<&(Digest4, u64)>,
        unknown: bool,
        ev: Option<&crate::nf_evidence::CanonTagEvidence>,
        // ⭐ T3: the block whose items are being folded (a spend's window anchor must be in its past; its window is the APPLIED one)
        carrier: Option<&crate::block::BlockId>,
    ) -> Option<bool> {
        if let Some((lc, stated)) = lc {
            let Some(e) = ev else { return Some(true) };
            let w = crate::nf_sparse::CanonAbsence { proof: e.wrapper.clone(), end: e.end, now: e.now, r: e.r, epoch: e.epoch, window_of: e.window_of, lc: [0; 8] };
            // ⛔ A-F148 (S-REASON-DROPPED): the item loses at the fold WITH its cause, said once per cause (`refusal_said`)
            return Some(match self.canon_absence_refusal_at(t, lc, *stated, &w, carrier) {
                Some(why) => {
                    crate::refusal_said::once("the fold judges a stated spend's tag spent", why);
                    true
                }
                None => false,
            });
        }
        if unknown {
            return Some(true); // an object tag `chain_object::object_tag_roles` has not read: fail closed
        }
        // ⭐ SC3b: in the tag's own shard's window (`None`, unknown here, where this node does not keep that shard)
        Some(self.shard_recent(self.tag_shard(t))?.holds(t))
    }

    /// ⭐ A-F114 — THE POOL DOOR'S READING OF A FRAMED OBJECT under the constant chain, the fold's rule exactly: each
    /// `Leg` by its wrapper (the i-th wrapper the tx carries for the i-th leg, in `object_tag_roles` order), each `OneTime`
    /// and every other lane tag (cover) by the window, and an `Unknown` tag refused. A courtesy; the fold decides.
    pub fn canon_object_absent(&self, tx: &crate::mempool::PqTx) -> bool {
        // ⛔ SOLSTICE M10: each refusal names its check (fixed strings; the 2-node rig's seats were refused here with no reason)
        let say = |why: &str| eprintln!("[object-absent] refused: {why}"); // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed string
        let Some(roles) = crate::chain_object::object_tag_roles(&tx.blob) else {
            // ⛔ SEAT-REQUEST-REFUSED (2026-11-29): the one return of this door that said nothing. MEASURED (bridge proof on b41f7064):
            // each rig node's own seat request was refused `NullifierWitnessRejected` 10 and 19 times with no line from any door.
            say("the object's lane tags have no roles (it does not decode as its class, or its signature does not authorise it)");
            return false;
        };
        let ws = tx.nullifier_absence.first().map(crate::nf_sparse::canon_wrappers).unwrap_or_default();
        let legs: Vec<(&[u8; 32], &Digest4, u64)> = roles
            .iter()
            .filter_map(|(t, r)| if let crate::chain_object::TagRole::Leg(lc, e) = r { Some((t, lc, *e)) } else { None })
            .collect();
        if legs.len() != ws.len() {
            say("its note legs and its wrappers differ in number");
            return false;
        }
        if roles.iter().any(|(_, r)| *r == crate::chain_object::TagRole::Unknown) {
            say("a lane tag of the object has no known role");
            return false;
        }
        // ⭐ A-F114 — A-F26's CLASS UNDER THE CONSTANT CHAIN: every slot of one DeFi batch names ONE chain end, or the ends
        // would partition its real slots (a wallet's end) from its covers (the builder's), as anchors once did (FOUND
        // 2026-11-22 reading the DefiSlots door for the covers pin)
        if crate::chain_object::unframe(&tx.blob).is_some_and(|(c, _)| c == crate::chain_object::Class::DefiSlots)
            && ws.windows(2).any(|p| p[0].end != p[1].end)
        {
            // ⛔ S-REASON-DROPPED (lane speed5-tests, 2026-12-09): the one return of this door that said nothing
            crate::refusal_said::once("the pool's framed-object door refuses a DeFi batch's slots", "its slots' wrappers name more than one chain end");
            return false;
        }
        if let Some(why) = legs.iter().zip(&ws).find_map(|((t, lc, e), w)| self.canon_absence_refusal(t, lc, *e, w)) {
            // ⛔ A-F148 (S-REASON-DROPPED, lane eco 2026-12-03): the door's own reason was reduced to a boolean here, so a refused
            // object answered with no cause on either side (the bridge proof's custody bond, eight times). Said once per cause
            // (`refusal_said`: bounded by the code's constants, never by traffic; a fixed string, no tag, key, note or amount).
            crate::refusal_said::once("the pool's framed-object door refuses a note leg's wrapper", why);
            say(&format!("a note leg's wrapper is refused: {why}"));
            return false;
        }
        let fresh = tx.nullifiers.iter().filter(|n| !legs.iter().any(|(t, _, _)| **t == n.0)).all(|n| !self.canon_recent.holds(&n.0));
        if !fresh {
            say("a one-time or cover tag is already in the window (a replay)");
        }
        fresh
    }
}

/// ⭐ PERFECT-CHAIN B4 — THE EPOCH A TRANSACTION'S FIRST LEG STATES (its first wrapper's `CanonAbsence::epoch`); 0 when it
/// carries none, which no door admits as a spend (a leg with no wrapper is refused before its epoch is read).
#[must_use]
pub fn stated_epoch(tx: &crate::mempool::PqTx) -> u64 {
    tx.nullifier_absence.first().map(crate::nf_sparse::canon_wrappers).and_then(|ws| ws.first().map(|w| w.epoch)).unwrap_or(0)
}

/// ⭐ A-F114 (B′) — THE ONE READER OF A SEND'S REAL INPUT under the constant chain: its spend tuple's nullifier (the
/// lane's first tag) and the leaf commitment its spend carrier proves (`Node::spend_tuple_of`: `nullifiers[0]`,
/// `membership_leaf_commit`). The wrapper is checked against exactly this pair, so it vouches for the note the spend carrier
/// opened and for no other (the cross-bind the member tuple used to make, `member_transition::cross_binds`). Every switch
/// reader (the pool gate, the member verdict, the producer's evidence, the tree statement) reads it here.
#[must_use]
pub fn canon_spend_input(tx: &crate::mempool::PqTx) -> Option<([u8; 32], Digest4)> {
    let t = crate::node::Node::spend_tuple_of(tx)?;
    Some((t.nullifier, crate::spend_frontier::cm_bytes_to_root(&t.leaf_commit)?))
}

/// ⭐⭐ SAT-PRIV step 4 — A PAYMENT'S TWO LEGS under the constant chain, THE ONE READING every door takes (the pool, the admit gates,
/// the tree member door, the leaf input): `[(its spend tag, lc_a, leg A's wrapper), (its t1, lc_b', leg B's wrapper)]`, from the
/// `Vec<CanonAbsence>` it carries (leg A's first). Each leg's wrapper is judged by `Node::canon_absence_refusal` at its own tag and
/// cross-bind: leg A's spend tag as before, leg B's t1 (an ordinary payment's fee stamp's tag, or a dummy's: its wrapper exempt in its
/// own ZK proof; a claim's claim tag beside a dummy leg B). `None` — no canon payment — unless the two wrappers state ONE end, window
/// root, epoch and window anchor (one carrier, one epoch a payment) and the payment's published `leaf_commit` is `P(lc_a, lc_b')`
/// (`whir_rec_block::payment_leaf_commit`), so a pair of wrappers speaks for exactly this spend.
/// §9.6: (2) each wrapper by `canon_absence_refusal`, at the caller; (3) creates nothing; (4) each tag refused twice by the window
/// and, beyond it, by its own wrapper; (5) two wrappers a payment, one wire size each; (6) parity: both legs meet the one door a
/// spend meets; (7) per payment, constant; (8) (a) proofs every node checks.
pub fn canon_payment_legs(tx: &crate::mempool::PqTx) -> Option<[([u8; 32], Digest4, crate::nf_sparse::CanonAbsence); 2]> {
    canon_payment_legs_why(tx).ok()
}

/// Which part of a payment's spend shape ([`crate::node::Node::spend_tuple_of`]: two output units, a carrier blob that is no framed
/// chain object, no bond notes, at least two nullifiers) a refused tx lacks. A fixed string; it decides nothing.
fn spend_shape_why(tx: &crate::mempool::PqTx) -> &'static str {
    match tx.output_units().map(|u| u.len()) {
        None => "no spend tuple: its outputs are not whole notes",
        Some(n) if n != 2 => "no spend tuple: it carries other than two outputs",
        _ if tx.blob.is_empty() => "no spend tuple: no carrier",
        _ if crate::chain_object::unframe(&tx.blob).is_some() => "no spend tuple: its carrier is a framed chain object",
        _ if !tx.bond_notes.is_empty() => "no spend tuple: it carries bond notes",
        _ if tx.nullifiers.len() < 2 => "no spend tuple: fewer than two nullifiers (its tag and claim tag)",
        _ => "no spend tuple",
    }
}

/// [`canon_payment_legs`] with the reason it refuses: the ONE reading of a payment's two legs, so a refusal names which of its four
/// conditions failed. MEASURED why (ecosystem run of bf3f9cdea, ui-live-send): six sends in a row were refused "a spend without its
/// two legs' wrappers" with nothing saying whether a wrapper was missing, the legs' ends or epochs differed, or the cross-bind failed.
/// DIGITAL-CASH-PRIVACY-REVIEWED: every reason is a fixed string; no note, tag, end or key.
pub fn canon_payment_legs_why(
    tx: &crate::mempool::PqTx,
) -> Result<[([u8; 32], Digest4, crate::nf_sparse::CanonAbsence); 2], &'static str> {
    let t = crate::node::Node::spend_tuple_of(tx).ok_or_else(|| spend_shape_why(tx))?;
    let lc = crate::spend_frontier::cm_bytes_to_root(&t.leaf_commit).ok_or("the leaf commit is not a root")?;
    let ws = tx.nullifier_absence.first().map(crate::nf_sparse::canon_wrappers).unwrap_or_default();
    let [a, b] = ws.as_slice() else {
        return Err(match ws.len() {
            0 => "no wrapper (the absence carries none)",
            1 => "one wrapper (the second leg's is missing)",
            _ => "more than two wrappers",
        });
    };
    if a.end != b.end {
        return Err("the two legs' wrappers name different window ends");
    }
    if (a.r, a.epoch, a.window_of) != (b.r, b.epoch, b.window_of) {
        return Err("the two legs' wrappers differ in root, epoch or window");
    }
    if usdm_decider::whir_rec_block::payment_leaf_commit(&a.lc, &b.lc) != lc {
        return Err("the legs' cross-bind P(lc_a, lc_b) is not the spend's leaf commit");
    }
    Ok([(t.nullifier, a.lc, a.clone()), (t.tag1, b.lc, b.clone())])
}

/// ⭐ A-F114 — A DEFI SLOT'S STATE under the constant chain, as custody's intake reads it (`defi_lane::NodeHost::slot_live`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonSlot {
    /// the window carries its nullifier: it can never be carried
    Spent,
    /// its held wrapper is refused by the canonical door at an end this node holds: it can never be carried as held
    Refused,
    /// no wrapper held yet, or one whose end the window no longer holds: its holder sends a fresh one (never dropped for it)
    Pending,
    /// carried
    Live,
}

impl crate::node::Node {
    /// ⭐ A-F114 — the state of a slot spending `nf` (bytes) under the cross-bind `lc`, from the window and the wrapper its
    /// holder relayed (`canon_held_wrappers`, one `CanonAbsence` a slot). The same door every spend meets
    /// (`canon_absence_refusal`); nothing here is a second rule.
    pub fn canon_slot_state(&self, nf: &[u8; 32], lc: &Digest4, stated_epoch: u64) -> CanonSlot {
        if self.canon_recent.holds(nf) {
            return CanonSlot::Spent;
        }
        let Some((_, held)) = self.canon_held_wrappers.iter().find(|(k, _)| k == nf) else { return CanonSlot::Pending };
        let ws: Vec<crate::nf_sparse::CanonAbsence> = postcard::from_bytes(held).unwrap_or_default();
        let Some(w) = ws.first() else { return CanonSlot::Pending };
        if self.canon_recent.ordinal_of_end(&w.end).is_none() {
            return CanonSlot::Pending;
        }
        // ⛔ A-F148 (S-REASON-DROPPED): a slot refused with its cause, said once per cause (`refusal_said`)
        if let Some(why) = self.canon_absence_refusal(nf, lc, stated_epoch, w) {
            if Self::another_sends_wrapper(w, lc, || self.canon_absence_refusal(nf, &w.lc, stated_epoch, w).is_none()) {
                crate::refusal_said::once(
                    "a DeFi slot waits for its own wrapper",
                    "the wrapper held for its tag proves another send of the slot (a fresh cross-bind each send): the fresher order or wrapper is on its way",
                );
                return CanonSlot::Pending;
            }
            crate::refusal_said::once("a DeFi slot's held wrapper is refused", why);
            CanonSlot::Refused
        } else {
            CanonSlot::Live
        }
    }

    /// ⛔ SLOT-PAIR (lane eco, 2026-12-07) — IS THE HELD WRAPPER `w` ANOTHER SEND'S OF THIS SLOT? A slot's order (or claim) and its
    /// wrapper reach a custodian in two messages (the lane's `Submit` gossip and the node's `CanonWrappers` relay), each store keyed
    /// by the slot's published tag and each keeping the LATEST. A wallet that sends an order again draws a fresh cross-bind blind
    /// (`defi_buy::deal_order`, `fresh_lc_blind`), so the tag stays and `lc` changes: until both messages of the new send arrive,
    /// the intake can hold one send's order beside the other send's wrapper. That pair fails the door though neither half is
    /// refused, and the intake DROPPED the slot for good (`SlotFate::LegRefused`). MEASURED (lap 16b, fd13 55fe5c762, rig
    /// eco-trade16, 14:07:36): node 0 took the XMR seed order's re-sent wrapper with no refusal at its relay door
    /// (`NodeRuntime::canon_wrappers_ingest` checks the same `(tag, lc)` door), then refused that wrapper for the slot in its
    /// intake and dropped the only real order of the pool; no batch carried it. So: when `w` fails for the slot's `lc` but PROVES
    /// under the cross-bind it states (`w.lc`, a wallet's and a cover's own: SAT-PRIV step 4), it is the slot's other send and
    /// the slot waits (`Pending`) for its own pair, which the latest-wins stores reach when the second message lands. A wrapper
    /// that states no cross-bind, the slot's own, or one it does not prove under is judged refused as before. `holds_own` runs
    /// the door again, only on a refusal (bounded: one more verify a slot a pass, the intake holds at most `DEFI_INTAKE_MAX`).
    /// AI resistance (a): a lying wrapper gains a `Pending` slot that is never carried, never a carried one; the door that
    /// decides carrying is unchanged.
    pub(crate) fn another_sends_wrapper(w: &crate::nf_sparse::CanonAbsence, lc: &Digest4, holds_own: impl FnOnce() -> bool) -> bool {
        w.lc != [0u64; 8] && w.lc != *lc && holds_own()
    }
}

/// How many held claims' wrappers a node keeps (`Node::canon_held_wrappers`): a protocol constant, the oldest leaving first.
pub const CANON_HELD_MAX: usize = 64;

std::thread_local! {
    /// The spender's wrappers for the ONE rpc call in progress on this thread (`scope_spender_wrappers`).
    static SPENDER_WRAPPERS: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// ⭐ A-F114 — THE SPENDER'S WRAPPERS FOR AN OBJECT IT SUBMITS. Every object route builds its pooled tx in one place
/// (`Node::spending_object_tx`), which under the old chain asked this node's spent view for the absence evidence. The
/// constant chain holds no such view: only the spender can prove its note unspent. So `rpc_http::route` reads a body's
/// `canon_absence_hex` (`postcard(Vec<CanonAbsence>)`, one per `Leg` of the object, in its order) into this scope for the
/// length of that one call, and the builder carries it. Dropped with the guard, so nothing outlives the call; a call
/// handed to another thread sees none and its object is refused at the pool, never at the fold (where a refused object
/// would burn the note it spends). O1-FOOTPRINT-REVIEWED: one call's bytes, released with the call.
#[must_use]
pub fn scope_spender_wrappers(bytes: Option<Vec<u8>>) -> SpenderWrappersScope {
    SPENDER_WRAPPERS.with(|c| *c.borrow_mut() = bytes);
    SpenderWrappersScope
}

/// The scoped wrappers of the call in progress, if it named any.
#[must_use]
pub fn spender_wrappers() -> Option<Vec<u8>> {
    SPENDER_WRAPPERS.with(|c| c.borrow().clone())
}

/// Clears the call's wrappers when the call ends.
pub struct SpenderWrappersScope;

impl Drop for SpenderWrappersScope {
    fn drop(&mut self) {
        SPENDER_WRAPPERS.with(|c| *c.borrow_mut() = None);
    }
}

impl crate::node::Node {
    /// ⭐ A-F114 2c — THE PRODUCER'S EVIDENCE under the constant chain: each selected tx's spend wrapper (its witness's
    /// `canon[i]`, paired with its i-th member tuple) laid at the lane position of that tuple's nullifier (the tag whose
    /// `cm_bytes_to_root` is the tuple's binder); every other position `None` (cover, `tag1`: the fold judges those by its
    /// window). A tx whose wrapper count is not its tuple count lays nothing, and its spend loses at the fold.
    pub fn canon_tag_evidence_for(&self, padded: &[[u8; 32]], txs: &[crate::mempool::PqTx]) -> Vec<u8> {
        let mut list: Vec<Option<crate::nf_evidence::CanonTagEvidence>> = vec![None; padded.len()];
        for tx in txs {
            // a framed object: its i-th wrapper at the lane position of its i-th `Leg` (`chain_object::object_tag_roles`)
            if let Some(roles) = crate::chain_object::unframe(&tx.blob).and_then(|_| crate::chain_object::object_tag_roles(&tx.blob)) {
                let ws = tx.nullifier_absence.first().map(crate::nf_sparse::canon_wrappers).unwrap_or_default();
                let legs: Vec<[u8; 32]> =
                    roles.iter().filter(|(_, r)| matches!(r, crate::chain_object::TagRole::Leg(..))).map(|(t, _)| *t).collect();
                if legs.len() == ws.len() {
                    for (t, w) in legs.iter().zip(&ws) {
                        if let Some(i) = padded.iter().position(|p| p == t) {
                            list[i] = Some(crate::nf_evidence::CanonTagEvidence { end: w.end, wrapper: w.proof.clone(), now: w.now, r: w.r, epoch: w.epoch, window_of: w.window_of });
                        }
                    }
                }
                continue;
            }
            // ⭐ A-F114 (B′): the spend's OWN input (its spend tuple), never a member tuple (the switch's form carries none)
            let Some((nf, _)) = canon_spend_input(tx) else { continue };
            let ws = tx.nullifier_absence.first().map(crate::nf_sparse::canon_wrappers).unwrap_or_default();
            // ⭐⭐ SAT-PRIV step 4: a payment carries TWO wrappers (legs A and B), proven in its leaf once it is in tree form (root-
            // proven, `node.rs` fold `root_proven`); a FULL-form two-leg payment lays no carried evidence here and loses at the fold
            // (fail closed on the item) — full payments are held into tree form before a block carries them (`node_runtime`
            // HELD-BY-NONE). One wrapper (an older single-leg spend) states its one input, as before.
            // ⛔ A-F203-UNTIED (lane o1, 2026-12-02): "held before a block carries them" is now true on every template, not assumed:
            // `Node::keep_full_payments_pooled` runs after `lay_pads` on the one production path and keeps every unheld full-form
            // two-leg payment pooled, so no honest block reaches this arm with one (S-ONE-WRAPPER-PAY's reviewed site).
            let [w] = ws.as_slice() else {
                continue; // one input, one wrapper: anything else states nothing
            };
            if let Some(i) = padded.iter().position(|t| *t == nf) {
                list[i] = Some(crate::nf_evidence::CanonTagEvidence { end: w.end, wrapper: w.proof.clone(), now: w.now, r: w.r, epoch: w.epoch, window_of: w.window_of });
            }
        }
        postcard::to_allocvec(&list).unwrap_or_default()
    }
}

// TWO-PARTY-REVIEWED: a pure function of the records in order; the cross-party claim (two nodes folding the same records
// in different arrival orders reach the same C) is pinned where the node folds records (node/pins.rs, A-F114).
#[cfg(test)]
mod u1e_d3b_window_tests {
    use super::*;

    /// Records `from .. from + n` (`from` an epoch's first, the run inside that epoch) stepped from `p0` by the page check's own
    /// rule, as page records.
    fn chain(p0: Digest4, from: u64, n: u64, salt: u64) -> Vec<CanonPageRecord> {
        let lanes = |x: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64((x * 31 + i as u64 + 1) % 0x7F00_0000)) };
        let (mut p, mut acc, mut ep) = (p0, Vec::new(), EpochCtx { start: p0, tags: Vec::new(), ls: Vec::new() });
        (from..from + n)
            .map(|i| {
                if i % crate::canon_carrier_core::SPAN as u64 == 0 {
                    acc = Vec::new();
                }
                let tags = vec![crate::spend_frontier::leaf_to_cm_bytes(of_lanes(&lanes(salt * 1_000_000 + i)))]; // the canonical tag form
                let leaves = vec![of_lanes(&lanes(salt * 2_000_000 + i))];
                let end = step_record_at(&p, &tags, &leaves, i, Some(&acc), Some(&ep)).expect("a step");
                acc.extend_from_slice(&tags);
                ep.tags.extend_from_slice(&tags);
                ep.ls.push(span_chain::leaves_root(&leaves.iter().map(to_lanes).collect::<Vec<_>>()).expect("a root"));
                p = end;
                let (end_b, leaves_b) = (digest_bytes(&end), leaves.iter().map(digest_bytes).collect());
                CanonPageRecord { i, end: end_b, tags, leaves: leaves_b, score: i, close: None }
            })
            .collect()
    }

    /// ⭐⭐ U1e-d3b PIN — A TAKEN SHARD's WINDOW IS THE CHAIN's WITHOUT A VOUCHED DIGEST: two honest pages from the floor link to
    /// each other and pass through the G-checked anchor, so the run is taken and its ring built. Refused: a first page that starts
    /// elsewhere, a second that does not link to the run's top, and a forged run that is consistent in itself but does not pass
    /// through the anchor's end (the pull then starts over).
    /// TWO-PARTY-REVIEWED: the custodian serves its ring's pages (`canon_page_serve`) and the taker checks them against the end G
    /// vouched (`AnchoredFill`); the pin holds the taker to the chain the custodian's honest pages make.
    #[test]
    fn u1e_d3b_a_taken_window_is_checked_through_its_anchor() {
        let ep = span_chain::EPOCH_FIXED_RECORDS as u64;
        let p0 = genesis();
        let recs = chain(p0, ep, 64, 1);
        let anchor_i = ep + 2 * crate::canon_carrier_core::SPAN as u64 - 1; // the end of the run's second span
        let anchor = (anchor_i, digest_of_bytes(&recs[(anchor_i - ep) as usize].end).expect("an end"));
        let page = |a: usize, b: usize, prev: [u8; 32]| CanonPage { prev, records: recs[a..b].to_vec(), shard: 3 };
        let mut f = AnchoredFill::new(anchor, ep);
        assert_eq!(f.ask(ep + 64), Some((ep, 64)), "the pull asks from its floor");
        assert!(!f.take(&page(16, 32, recs[15].end)), "⛔ a page that does not start at the floor was taken");
        assert!(f.take(&page(0, 32, digest_bytes(&p0))), "⛔ the honest first page was refused");
        assert_eq!(f.top(), (ep + 32, true), "the run reaches past the anchor");
        assert!(!f.take(&page(32, 48, recs[0].end)), "⛔ a page not linked to the run's top was taken");
        assert!(f.take(&page(32, 64, recs[31].end)), "⛔ the honest second page was refused");
        assert_eq!(f.top(), (ep + 64, true));
        assert!(f.ring().is_some() && f.top_end() == digest_of_bytes(&recs[63].end), "⛔ the window ring or its top end");
        // a forged run: consistent in itself, but its end at the anchor's index is not the G-checked one
        let forged = chain(p0, ep, 64, 2);
        let mut g = AnchoredFill::new(anchor, ep);
        assert!(!g.take(&CanonPage { prev: digest_bytes(&p0), records: forged[0..32].to_vec(), shard: 3 }), "⛔ a forged run through the anchor's index was taken");
        assert_eq!(g.top(), (ep, false), "⛔ the refused run was kept");
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn certified_rejoin_rechecks_the_prior_ring_and_discards_a_stale_score() {
        let full = CanonRecent::genesis();
        let mut rows: std::collections::VecDeque<_> = full.range(0, 408).into();
        let state = CanonState {
            index: 408, c: digest_bytes(&rows.back().unwrap().1),
            window: window_digest_of(rows.iter().map(|r| (r.0, r.1, r.4))),
            ..Default::default()
        };
        let mut fill = CanonFill::new(state).unwrap();
        let (from, n) = fill.ask().unwrap();
        let page = window_page(&full.ring, &full.hints, from, usize::from(n), 0).unwrap();
        rows.truncate(390);
        fill.prior = Some(Box::new(PriorWindow { rows: rows.clone(), hints: Default::default() }));
        let mut stale = fill.clone();
        stale.prior.as_mut().unwrap().rows[5].4 += 1;
        assert_eq!(fill.take_with_prior(&page), FillStep::Done);
        assert_eq!(fill.into_records(), full.range(0, 408));
        assert_eq!(stale.take_with_prior(&page), FillStep::Restart);
        assert!(stale.prior.is_none());
        assert_eq!(stale.ask(), Some((from, n)));
        assert_eq!(stale.take_with_prior(&page), FillStep::Progress);
    }

    #[test]
    fn a_join_restores_only_the_linked_idle_prefix_within_the_serving_margin() {
        let idle = CanonRecent::genesis();
        for (index, first) in [(1048u64, 16u64), (1059, 32), (1536, 512), (1537, 512)] {
            let state = CanonState { index, c: digest_bytes(&genesis()), ..Default::default() };
            let mut fill = CanonFill::new(state).unwrap();
            assert_eq!(fill.need_from(), first);
            // Only exercise installation after the separate page/digest test above.
            // Keep the pulled tail distinguishable and compare every row unchanged.
            fill.want_top = genesis_epoch()[first as usize - 1].1;
            let mut row = idle.ring[0].clone();
            for i in first..index {
                row.0 = i;
                row.4 = i;
                fill.got.push_back(row.clone());
            }
            let mut wrong = fill.clone();
            wrong.want_top = genesis();
            assert_eq!(wrong.into_base_records()[0].0, first);
            assert_eq!(fill.clone().into_records()[0].0, first);
            let tail = fill.got.clone();
            let joined = fill.into_base_records();
            let prefix = if index <= (CANON_RECENT_RECORDS + CANON_SERVE_MARGIN) as u64 { first as usize } else { 0 };
            assert!(joined.len() <= CANON_RECENT_RECORDS + CANON_SERVE_MARGIN);
            assert!(joined.iter().take(prefix).eq(idle.ring.iter().take(prefix)));
            assert!(joined[prefix..].iter().eq(tail.iter()));
        }
    }

    fn tag(i: u8) -> [u8; 32] {
        let mut t = [0u8; 32];
        t[0] = i;
        t[31] = 0xA5;
        t
    }

    /// ⭐ A-F139 — A WRITE IN FLIGHT NEVER UNDOES A REWIND. RED before A-F139: the saver's `store(top)` after its write raised
    /// the cursor a rewind had just lowered, so the abandoned branch's slots were never rewritten.
    #[test]
    fn af139_a_write_captured_before_a_rewind_never_raises_the_cursor_past_it() {
        let saved = CanonSaved::default();
        saved.set(100);
        let (from, epoch) = saved.get();
        assert_eq!(from, 100, "CALIBRATION: the cursor stands at 100");
        saved.lower(90); // a fold rewind lands while the write captured at `epoch` runs
        saved.landed(epoch, 120);
        assert_eq!(saved.get().0, 90, "⛔ A-F139: the write's landing undid the rewind (slots 90.. never rewritten)");
        let (_, now) = saved.get();
        saved.landed(now, 120);
        assert_eq!(saved.get().0, 120, "⛔ a write with no change below it since its capture did not advance the cursor");
    }

    /// The chain moves with every record, depends on order and content, and an idle record still steps it.
    #[test]
    fn the_chain_is_order_and_content_bound_and_idle_records_step_it() {
        let g = genesis();
        let st = |c: &Digest4, t: &[[u8; 32]], l: &[Digest4], i: u64| record_step(c, t, l, i).expect("a record of the one shape");
        assert_ne!(g, [0u64; 8], "genesis is a domain image, never zero");
        let a = st(&g, &[tag(1), tag(2)], &[], 0);
        let b = st(&g, &[tag(2), tag(1)], &[], 0);
        assert_ne!(a, b, "tag order is part of the chain");
        assert_ne!(a, st(&g, &[tag(1), tag(3)], &[], 0), "tag content is part of the chain");
        assert_ne!(st(&g, &[], &[], 0), g, "an idle record steps the chain");
        let ab = st(&st(&g, &[tag(1)], &[], 0), &[tag(2)], &[], 1);
        let ba = st(&st(&g, &[tag(2)], &[], 0), &[tag(1)], &[], 1);
        assert_ne!(ab, ba, "record order is part of the chain");
        assert_ne!(st(&g, &[tag(1)], &[[3u64; 8]], 0), st(&g, &[tag(1)], &[], 0), "the outputs are part of the chain");
        assert_ne!(st(&g, &[tag(1)], &[], 0), st(&g, &[tag(1)], &[], 1), "the record index is part of the chain");
        assert!(record_step(&g, &[], &vec![[1u64; 8]; RECORD_LEAVES + 1], 0).is_none(), "a record past the one shape is refused");
    }

    /// A production span: 16 records of 256 tags (distinct across records) and 256 leaves.
    fn prod_span(first: u64) -> Vec<(u64, Vec<[u8; 32]>, Vec<Digest4>)> {
        (first..first + crate::canon_carrier_core::SPAN as u64)
            .map(|i| {
                let tags = (0..RECORD_TAGS as u64).map(|t| { let mut x = [0u8; 32]; x[..8].copy_from_slice(&(i * 1000 + t + 1).to_le_bytes()); x[31] = 0x5A; x }).collect();
                let leaves = (0..RECORD_LEAVES as u64).map(|t| [i + 1, t + 1, 3, 4, 5, 6, 7, 8]).collect();
                (i, tags, leaves)
            })
            .collect()
    }

    /// The chain over records, as the fold steps it: each record step, and at a span's close the span step.
    fn chain_over(g: Digest4, recs: &[(u64, Vec<[u8; 32]>, Vec<Digest4>)]) -> Vec<Digest4> {
        let mut c = g;
        let mut acc: Vec<[u8; 32]> = Vec::new();
        // ⭐ B4b: the epoch being gathered (its start and earlier records), for its close
        let mut ep = EpochCtx { start: g, tags: Vec::new(), ls: Vec::new() };
        recs.iter()
            .map(|(i, t, l)| {
                if i % crate::canon_carrier_core::SPAN as u64 == 0 {
                    acc.clear();
                }
                if i % span_chain::EPOCH_FIXED_RECORDS as u64 == 0 {
                    ep = EpochCtx { start: c, tags: Vec::new(), ls: Vec::new() };
                }
                c = step_record_at(&c, t, l, *i, Some(&acc), Some(&ep)).expect("a record steps");
                acc.extend_from_slice(t);
                ep.tags.extend_from_slice(t);
                ep.ls.push(span_chain::leaves_root(&l.iter().map(to_lanes).collect::<Vec<_>>()).expect("a leaf root"));
                c
            })
            .collect()
    }

    /// ⭐ B1 — A RUN LINKS ONLY AS THE CHAIN STEPS IT: two production spans link from genesis; a tag changed in a closed span,
    /// a tag dropped, a page that starts mid-span (strict) all refuse; this node's own run that starts mid-span links from its
    /// first partial span's close (lenient), and a forged end after that anchor still refuses.
    #[test]
    fn b1_a_run_links_only_as_the_span_form_steps_it() {
        let g = genesis();
        let recs: Vec<_> = prod_span(0).into_iter().chain(prod_span(16)).collect();
        let ends = chain_over(g, &recs);
        let refs = |rs: &[(u64, Vec<[u8; 32]>, Vec<Digest4>)], es: &[Digest4]| -> Vec<(u64, Digest4, Vec<[u8; 32]>, Vec<Digest4>)> {
            rs.iter().zip(es).map(|((i, t, l), e)| (*i, *e, t.clone(), l.clone())).collect()
        };
        let view = |v: &[(u64, Digest4, Vec<[u8; 32]>, Vec<Digest4>)]| -> Vec<(u64, Digest4, Vec<[u8; 32]>, Vec<Digest4>)> { v.to_vec() };
        let owned = refs(&recs, &ends);
        let as_run = |v: &[(u64, Digest4, Vec<[u8; 32]>, Vec<Digest4>)]| v.iter().map(|(i, e, t, l)| (*i, *e, t.clone(), l.clone())).collect::<Vec<_>>();
        let check = |v: &[(u64, Digest4, Vec<[u8; 32]>, Vec<Digest4>)], prev: Option<Digest4>, strict: bool| -> bool {
            let r: Vec<(u64, Digest4, &[[u8; 32]], &[Digest4])> = v.iter().map(|(i, e, t, l)| (*i, *e, t.as_slice(), l.as_slice())).collect();
            links(prev, &r, strict)
        };
        assert!(check(&owned, Some(g), true), "⛔ two honest spans do not link from genesis");
        let mut changed = as_run(&owned);
        changed[20].2[100][3] ^= 1; // a tag of span 1, whose close is in the run
        assert!(!check(&changed, Some(g), true), "⛔ a changed tag in a closed span linked");
        let mut dropped = as_run(&owned);
        dropped[5].2.pop();
        assert!(!check(&dropped, Some(g), true), "⛔ a dropped tag linked");
        let mid = view(&owned[8..]);
        assert!(!check(&mid, Some(ends[7]), true), "⛔ a page starting mid-span linked (its first close cannot be re-stepped)");
        assert!(check(&mid, None, false), "⛔ this node's own run from mid-span did not link from its anchor");
        let mut forged = view(&owned[8..]);
        forged[12].1[0] ^= 1; // record 20's end, after the anchor (record 15)
        assert!(!check(&forged, None, false), "⛔ a forged end after the anchor linked");
    }

    /// The window answers "spent after T" by lookup, forgets only what left the window, and never exceeds its bound.
    #[test]
    fn the_recent_window_answers_spent_after_and_stays_bounded() {
        let mut w = CanonRecent::default();
        let mut c = genesis();
        // ⛔ the ring holds the judged window AND the serve margin (A-F114 U2): its bound is their sum, never the window alone
        // (the old `CANON_RECENT_RECORDS` bound was stale since U2 and red on main: 1,034 held of 1,034 pushed)
        let bound = CANON_RECENT_RECORDS + CANON_SERVE_MARGIN;
        for o in 1..=(bound as u64 + 10) {
            let tags = std::sync::Arc::new(vec![tag((o % 200) as u8), { let mut t = tag(0); t[1] = (o >> 8) as u8; t[2] = o as u8; t }]);
            c = record_step(&c, &tags, &[], o).expect("a record of the one shape");
            w.push(o, c, tags, std::sync::Arc::new(Vec::new()), o);
        }
        assert_eq!(w.len(), bound, "the window never exceeds its bound");
        let last = bound as u64 + 10;
        let mut t_last = tag(0);
        t_last[1] = (last >> 8) as u8;
        t_last[2] = last as u8;
        assert!(w.spent_after(&t_last, last - 1), "a tag of the newest record is spent after the record before it");
        assert!(!w.spent_after(&t_last, last), "and not after the newest record itself");
        assert_eq!(w.ordinal_of_end(&c), Some(last), "the newest end is found");
        assert_eq!(w.ordinal_of_end(&genesis()), None, "an end outside the window is not");
        let mut t_old = tag(0);
        t_old[1] = 0;
        t_old[2] = 3;
        assert!(!w.spent_after(&t_old, 0), "a tag only an evicted record carried is forgotten");
    }

    /// ⭐ THE NODE'S VALUE IS THE CARRIER'S (B4b): an epoch-chain leaf proven over a production epoch ends at exactly the value
    /// the node's fold steps to at the epoch's close (record steps, span steps, then the close with `G`), and verifies at the
    /// door's shape there (the node and the circuit compute one chain); a note whose epoch tag the epoch carries has no leaf.
    #[test]
    fn a_carrier_over_an_epoch_ends_at_the_nodes_close() {
        let g = genesis();
        let recs: Vec<_> = (0..span_chain::EPOCH_FIXED_SPANS as u64).flat_map(|s| prod_span(s * crate::canon_carrier_core::SPAN as u64)).collect();
        let ends = chain_over(g, &recs);
        let rs: Vec<SpanRecord> = recs.iter().map(|(i, t, l)| record(t, l, *i)).collect();
        let ep = usdm_agg::epoch_chain::epoch_rec(&to_lanes(&g), &rs).expect("the epoch reads");
        assert_eq!(usdm_agg::epoch_chain::step_g(&to_lanes(&g), &ep), Some(to_lanes(&ends[511])), "⛔ the carrier chain's close is not the node's");
        let nf = tag_lanes(&tag(200));
        let e = [(nf, to_lanes(&recs[3].2[7]), <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO)];
        let p = usdm_agg::absence_u::prove_epochs(&e, to_lanes(&g), &[false], std::slice::from_ref(&ep)).expect("an absent note proves");
        let d = usdm_agg::absence_u::list_digest(&e);
        assert!(usdm_agg::absence_u::verify(&p, SPEND_SHAPE, &d, &to_lanes(&g), &[false], &to_lanes(&ends[511]), &[true]), "made in this epoch: the bit is set at the node's close");
        let mut spent_ep = ep.clone();
        spent_ep.tags.push(usdm_agg::absence_ssa::bucketed_lanes(&usdm_agg::epoch_tag::tag_lanes(&nf, 0), <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO));
        assert!(usdm_agg::absence_u::prove_epochs(&e, to_lanes(&g), &[false], &[spent_ep]).is_none(), "made and spent here: no carrier");
    }

    // ── lane eco, 2026-12-06: the Solstice landing's S-UNTESTED census (pillar 11) named these production functions as reached by no
    // test; each pin states what the function guarantees and a forgery it refuses.

    /// The idle epoch's context, exactly as [`genesis_epoch`] builds it.
    fn idle_ctx() -> EpochCtx {
        let ll: Vec<Lanes> = Vec::new();
        let empty_l = span_chain::leaves_root(&ll).expect("an empty record's leaf root");
        EpochCtx { start: genesis(), tags: Vec::new(), ls: vec![empty_l; span_chain::EPOCH_FIXED_RECORDS - 1] }
    }

    /// ⭐ B1b — THE IDLE GENESIS EPOCH (`genesis_epoch`): one record per index 0 .. EPOCH, each end the record step of the one before
    /// it from `genesis()` (so every node starts its window at the same ends), every end distinct (an idle record still moves the
    /// chain), and one slice for the whole process (computed once).
    #[test]
    fn b1b_the_idle_genesis_epoch_is_every_index_once_each_end_stepped_from_the_last() {
        let e = genesis_epoch();
        assert_eq!(e.len(), span_chain::EPOCH_FIXED_RECORDS, "one idle record per index of the epoch");
        assert!(e.iter().enumerate().all(|(i, (idx, _))| *idx == i as u64), "indexes 0 .. EPOCH, in order");
        let ends: std::collections::BTreeSet<Digest4> = e.iter().map(|(_, c)| *c).collect();
        assert_eq!(ends.len(), e.len(), "⛔ two idle records share an end: an idle record did not move the chain");
        assert!(!ends.contains(&genesis()), "no idle end is the chain before any record");
        let ctx = idle_ctx();
        assert_eq!(step_record_at(&genesis(), &[], &[], 0, Some(&[]), Some(&ctx)), Some(e[0].1), "the first idle end is genesis stepped once");
        assert_eq!(step_record_at(&e[0].1, &[], &[], 1, Some(&[]), Some(&ctx)), Some(e[1].1), "each next end is the last one stepped once");
        assert!(std::ptr::eq(e, genesis_epoch()), "computed once a process: the same slice on every call");
    }

    /// ⭐ SC4 — A MERGE STEP (`merge_ends`): the one definition (`span_merge::merge_step`), bound to which shard's end absorbs which and
    /// to the step's index, and never the record step that names the sibling's end as its one leaf (the merge has its own domain, so
    /// no record can stand in for a reshard).
    #[test]
    fn sc4_a_merge_step_is_the_one_definition_and_bound_to_order_and_index() {
        let g = genesis();
        let a = record_step(&g, &[tag(1)], &[], 0).expect("a record");
        let b = record_step(&g, &[tag(2)], &[], 0).expect("a record");
        let m = merge_ends(&a, &b, 7);
        assert_eq!(m, of_lanes(&usdm_agg::span_merge::merge_step(&to_lanes(&a), &to_lanes(&b), 7)), "the one definition");
        assert_ne!(m, merge_ends(&b, &a, 7), "which end absorbs which is part of the merge");
        assert_ne!(m, merge_ends(&a, &b, 8), "the step's index is part of the merge");
        assert_ne!(m, record_step(&a, &[], &[b], 7).expect("a record step"), "⛔ a merge equals a record whose leaf is the sibling's end: a record could forge a reshard");
    }

    /// ⭐ A-F114 U2 / B1 — A JOINER'S PAGE IS CHECKED LINK BY LINK (`check_canon_page`): the first page of the idle records every node
    /// starts its window with passes from genesis, and so does the next span's page from the first span's last end; a page with one end
    /// changed, one that starts off a span's first record, an empty page, one past [`CANON_PAGE_RECORDS`], one whose `prev` is not the
    /// end before it, and one whose record holds a tag past the one shape are each REFUSED.
    #[test]
    fn u2_a_canon_page_is_checked_link_by_link_and_every_forged_page_is_refused() {
        let e = genesis_epoch();
        let span = crate::canon_carrier_core::SPAN;
        let record = |k: usize| CanonPageRecord { i: e[k].0, end: digest_bytes(&e[k].1), tags: Vec::new(), leaves: Vec::new(), score: e[k].0, close: None };
        let page_of = |prev: Digest4, from: usize, n: usize| CanonPage { prev: digest_bytes(&prev), records: (from..from + n).map(record).collect(), shard: 0 };
        let honest = page_of(genesis(), 0, CANON_PAGE_RECORDS);
        let (prev, out) = check_canon_page(&honest).expect("CALIBRATION: the idle epoch's first page links from genesis");
        assert_eq!((prev, out.len()), (genesis(), CANON_PAGE_RECORDS));
        assert!(out.iter().zip(e.iter()).all(|(r, (j, d))| r.0 == *j && r.1 == *d), "the decoded records are the page's");
        assert!(check_canon_page(&page_of(e[span - 1].1, span, span)).is_some(), "CALIBRATION: the second span's page links from the first span's last end");
        let mut forged = honest.clone();
        forged.records[5].end[0] ^= 1;
        assert!(check_canon_page(&forged).is_none(), "⛔ a page with one end changed passed");
        assert!(check_canon_page(&page_of(e[0].1, 1, 8)).is_none(), "⛔ a page that starts off a span's first record passed (a span closing in it would not be whole)");
        assert!(check_canon_page(&CanonPage { prev: digest_bytes(&genesis()), records: Vec::new(), shard: 0 }).is_none(), "⛔ an empty page passed");
        let mut long = honest.clone();
        long.records.push(record(CANON_PAGE_RECORDS));
        assert!(check_canon_page(&long).is_none(), "⛔ a page past CANON_PAGE_RECORDS passed: the judged work would grow with the page");
        assert!(check_canon_page(&page_of(e[3].1, 0, span)).is_none(), "⛔ a page whose prev is not the end before its first record passed");
        let mut fat = page_of(genesis(), 0, span);
        fat.records[0].tags = vec![[7u8; 32]; RECORD_TAGS + 1];
        assert!(check_canon_page(&fat).is_none(), "⛔ a record past the one shape passed");
    }

    /// ⭐ B4b — AN EPOCH CLOSE BY ITS HINT (`close_by_hint`, through `step_record_hinted` and alone): the idle epoch's closing record
    /// (index EPOCH − 1), stepped by the hint its context gives, reaches the end every node starts its window with; a hint with another
    /// tag root, leaf root or start closes to another end (or is not canonical), so a forged hint is caught by the end it must reach.
    #[test]
    fn b4b_an_epoch_close_by_its_hint_reaches_the_chains_end_and_a_forged_hint_does_not() {
        let e = genesis_epoch();
        let last = span_chain::EPOCH_FIXED_RECORDS - 1;
        let h = close_hint_of(&idle_ctx(), &[], &[]).expect("the idle epoch's close hint");
        assert_eq!(step_record_hinted(&e[last - 1].1, &[], &[], last as u64, Some(&[]), &h), Some(e[last].1), "CALIBRATION: the hint closes the idle epoch at the end every node holds");
        let r = record_step(&e[last - 1].1, &[], &[], last as u64).expect("the closing record steps");
        let s = span_step(&r, &[], span_chain::span_of(last as u64)).expect("its span steps");
        assert_eq!(close_by_hint(&s, &h, last as u64), Some(e[last].1), "the close alone, from the span-stepped end");
        for (what, forge) in [("tag root", 0usize), ("leaf root", 1), ("start", 2)] {
            let mut bad = h;
            match forge {
                0 => bad.e_root[0] ^= 1,
                1 => bad.w_root[0] ^= 1,
                _ => bad.start[0] ^= 1,
            }
            assert_ne!(close_by_hint(&s, &bad, last as u64), Some(e[last].1), "⛔ a hint with another {what} closed the epoch at the chain's end");
        }
        assert!(step_record_hinted(&e[last - 2].1, &[], &[], last as u64 - 1, Some(&[]), &h).is_none(), "a record that closes no epoch takes no hint");
    }
}

impl crate::node::Node {
    /// ⭐ A-F114 U2 — the canonical chain this node stands on, as the state a joiner is vouched (`sync::NullifierSnapshot`).
    /// Zero on today's chain (the switch off), so every node commits the same value there.
    #[must_use]
    pub fn canon_state(&self) -> CanonState {
        if !canon_live() {
            return CanonState::default();
        }
        CanonState {
            index: self.canon_index,
            c: digest_bytes(&self.canon_c),
            window: self.canon_recent.window_digest(),
            seqs: (self.canon_decoy_seq, self.canon_bounty_seq, self.canon_theft_seq),
            k: self.canon_k,
            // ⭐ U1e-d3 (A-F135): NO shard j ≥ 1's end or window is vouched — a custodian moves it at every record and a follower only
            // at a span adoption, so two honest nodes would state two digests at one point; the shards are vouched through the merged
            // state G (in the succinct state, moved only by chain objects). The field stays: the empty list's digest.
            shards_digest: canon_shards_digest(&[]),
        }
    }

    /// ⭐ SOLSTICE SC3b / U1e-d3 — A JOINER'S (or a re-anchored node's) SHARD CHAINS: none is vouched (A-F135), so none is installed
    /// from a bundle: every shard j ≥ 1 of the adopted epoch's width is held by nothing here and followed by the merged state; a
    /// shard this node's custody names is taken from a G-anchored window (row U1e-d3b), never from an unvouched list. A held shard
    /// from before a re-anchor is dropped with it (its end is at another point of the chain).
    pub fn adopt_certified_canon_shards(&mut self, canon: &CanonState, list: &[([u8; 32], [u8; 32])]) {
        if !canon_live() {
            return;
        }
        if !list.is_empty() {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a count only.
            eprintln!("[canon] ⛔ U1e-d3: a bundle listed {} shard chains — none is vouched, none installed", list.len());
        }
        let ep = span_chain::EPOCH_FIXED_RECORDS as u64;
        let k = canon.k.iter().find(|(e, _, _)| *e == canon.index / ep).map_or(1, |x| x.1).max(1) as usize;
        // ⭐ U1e-d3c: none held (an empty map at the adopted width), so nothing a shard is kept here until it is taken
        self.canon_shards = ShardMap::new(k);
        self.canon_shard_fills = ShardMap::new(k);
        self.succinct_shards = ShardMap::new(k);
        self.canon_shard_provers = ShardMap::new(k);
        self.canon_shard_saved.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    }

    /// ⭐ A-F114 U2 — install an adopted bundle's canonical chain: its index, end and counters at once, its window by the pull
    /// ([`CanonFill`]). A chain with no records installs whole (its window is empty; the digest must still be the empty one).
    pub fn adopt_certified_canon(&mut self, state: CanonState) {
        if !canon_live() {
            return;
        }
        let Some(mut fill) = CanonFill::new(state) else {
            eprintln!("[canon] ⛔ A-F114 U2: an adopted bundle names a non-canonical chain end — nothing installed");
            return;
        };
        self.canon_index = state.index;
        self.canon_k = state.k; // ⭐ SC2
        self.canon_c = digest_of_bytes(&state.c).unwrap_or(self.canon_c);
        (self.canon_decoy_seq, self.canon_bounty_seq, self.canon_theft_seq) = state.seqs;
        let recent = std::mem::take(&mut self.canon_recent);
        fill.prior = if let Some(pending) = self.canon_fill.take() {
            pending.prior
        } else if !recent.ring.is_empty() {
            Some(Box::new(PriorWindow { rows: recent.ring, hints: recent.hints }))
        } else {
            None
        };
        self.canon_saved_top.lower(0); // A-F139: the window is replaced whole — every slot is rewritten once it lands
        self.canon_missing = 0;
        self.canon_prefix.clear();
        self.canon_rewind.clear(); // the adopted state has no local fold history to rewind into
        if fill.whole() && window_digest_of(std::iter::empty()) == state.window {
            self.canon_fill = None;
        } else {
            // DIGITAL-CASH-PRIVACY-REVIEWED: the chain's own record index only.
            eprintln!("[canon] A-F114 U2: adopted the canonical chain at record {} — pulling its window before the fold moves", state.index);
            self.canon_fill = Some(fill);
        }
    }

    /// The pull's next ask (`[33][from][count]`), while a window is being pulled.
    #[must_use]
    pub fn canon_fill_ask(&self) -> Option<Vec<u8>> {
        if let Some(f) = self.canon_fill.as_ref() {
            let (from, count) = f.ask()?;
            return Some(canon_page_ask(from, count));
        }
        // ⭐ SC3b: then each shard chain's pull, in shard order
        let (j, f) = self.canon_shard_fills.iter().next()?;
        let (from, count) = f.ask()?;
        Some(canon_page_ask_shard(from, count, u16::try_from(j).ok()?))
    }

    /// ⭐ A-F114 U2 — serve a kind-33 ask from the records this node holds (the judged window and the serve margin):
    /// `CANON_PAGE_TAG ‖ postcard(CanonPage)`, or the tag alone when it does not hold the whole run. Public chain data, the
    /// same for every asker (the tags every block carries and the ends every node derives).
    #[must_use]
    pub fn canon_page_serve(&self, req: &[u8]) -> Vec<u8> {
        let mut out = CANON_PAGE_TAG.to_vec();
        let Some((from, count, shard)) = parse_canon_page_ask_shard(req) else { return out };
        let count = usize::from(count).min(CANON_PAGE_RECORDS);
        let pulling = if shard == 0 { self.canon_fill.is_some() } else { self.canon_shard_fills.get(usize::from(shard)).is_some() };
        if pulling || count == 0 {
            return out; // a node still pulling its own window serves none of it
        }
        // ⭐ SC3b: the asked shard chain's ring (a shard not kept serves none)
        let Some(ring) = self.shard_recent(usize::from(shard)) else { return out };
        let Some(page) = window_page(&ring.ring, &ring.hints, from, count, shard) else { return out };
        if let Ok(b) = postcard::to_allocvec(&page) {
            out.extend_from_slice(&b);
        }
        out
    }

    /// ⭐ A-F114 U2 — take a `CANONPGE` answer (after the tag). `true` when it moved the pull.
    /// §9.6 DOOR (a new ingress path: records of the canonical window from a peer):
    /// (1) proof of work — none here: the state the pull ends at was vouched by `VOUCHERS` mined headers at the join door
    ///     (`join_proof::verify_join`, the state digest binds `NullifierSnapshot::canon`) before this door opens;
    /// (2) its own proof — each record's end is `record_step` of the end before it and the run ends at the end already held
    ///     (`check_canon_page`, `CanonFill::take`): a forged record needs a Poseidon2 collision; scores are bound by the
    ///     window digest at the end;
    /// (3) value — none created or moved: the records are read by the judge, never credited from;
    /// (4) replay — an unasked run, a run already held or one that does not end where the pull stands is `Refused`;
    /// (5) work bound — one page ≤ `CANON_PAGE_RECORDS` records of the one record shape, checked before any hash; a pull holds
    ///     one new window. Check at most one prior ring locally, each page through the same validator.
    /// (6) parity — the HTTP `/canon/records` route a wallet reads serves the same records, and the wallet checks the same links;
    /// (7) scale — one incoming window plus one prior ring, constant in the bonded set, users and height.
    /// (8) AI RESISTANT (a): a hash chain into a vouched end; a lying server gains a refused page, a persuasive one nothing.
    pub fn canon_page_take(&mut self, body: &[u8]) -> bool {
        let Some(page) = crate::chain_object::decode_exact::<CanonPage>(body) else { return false };
        if page.shard > 0 {
            // ⭐⭐ U1e-d3b: a taken shard's anchored pull takes its pages first
            if let Some(t) = self.canon_shard_takes.get_mut(usize::from(page.shard)) {
                return t.take(&page);
            }
            return self.canon_shard_page_take(&page); // ⭐ SC3b
        }
        let Some(fill) = self.canon_fill.as_mut() else { return false };
        match fill.take_with_prior(&page) {
            FillStep::Progress => true,
            FillStep::Refused => false,
            FillStep::Restart => {
                eprintln!("[canon] ⛔ A-F114 U2: a pulled window does not reach the vouched digest — the pull starts over");
                true
            }
            FillStep::Done => {
                let Some(fill) = self.canon_fill.take() else { return false };
                self.canon_recent = CanonRecent::default();
                let hints = fill.hints();
                self.canon_saved_top.lower(0); // A-F139: the pulled window replaces every slot
                for (i, c, t, l, sc) in fill.into_base_records() {
                    self.canon_recent.push(i, c, t, l, sc);
                }
                for (i, h) in hints {
                    self.canon_recent.set_hint(i, h);
                }
                self.rebuild_canon_imt(); // ⭐ SOLSTICE V2-f: the epoch tree is the window's open-epoch tags
                // DIGITAL-CASH-PRIVACY-REVIEWED: a count and the chain's own record index.
                eprintln!("[canon] A-F114 U2: the window is whole ({} records to record {}) — the fold moves", self.canon_recent.len(), self.canon_index);
                true
            }
        }
    }
}

impl crate::node::Node {
    /// ⭐ SOLSTICE SC3b — a shard chain j ≥ 1's pulled page (the same `CanonFill` door as shard 0's: each record a link into that
    /// shard's VOUCHED end, the whole window to its vouched digest). Whole: its ring installed and its open epoch's tag tree rebuilt
    /// from it (`Node::imt_of_ring`), so it folds from here. `true` when it moved the pull.
    pub fn canon_shard_page_take(&mut self, page: &CanonPage) -> bool {
        let j = usize::from(page.shard);
        let Some(fill) = self.canon_shard_fills.get_mut(j) else { return false };
        match fill.take(page) {
            FillStep::Progress => true,
            FillStep::Refused => false,
            FillStep::Restart => true,
            FillStep::Done => {
                let Some(fill) = self.canon_shard_fills.remove(j) else { return false };
                let mut ring = CanonRecent::default();
                let hints = fill.hints();
                for (i, c, t, l, sc) in fill.into_records() {
                    ring.push(i, c, t, l, sc);
                }
                for (i, h) in hints {
                    ring.set_hint(i, h);
                }
                let imt = Self::imt_of_ring(&ring, self.canon_index);
                if let Some(sh) = self.canon_shards.get_mut(j) {
                    sh.recent = Some(ring);
                    sh.imt = Some(imt);
                }
                // DIGITAL-CASH-PRIVACY-REVIEWED: a shard index and the chain's own record index.
                eprintln!("[canon] SC3b: shard {j}'s window is whole to record {} — it folds", self.canon_index);
                true
            }
        }
    }
}

/// ⭐ A-F114 U3 — the canonical chain's state at one point: `(index, end, (decoy, bounty, theft) counters)`, and (⭐ SC3) every
/// shard chain j ≥ 1's end and the shard-count ring, so a fold rewind puts every shard back (a fold reorg rewinds all of them).
/// ⭐ U1e-d3: a shard this node does not hold has no end here (`None`), and a rewind leaves it unheld.
/// ⭐ U1e-d3c: `(the width, each HELD shard's (index, end))` — O(held).
pub type CanonSnap = (u64, Digest4, (u64, u64, u64), (usize, Vec<(usize, Option<Digest4>)>), KRing);

/// ⭐ A-F139 (lane selfheal, 2026-11-25) — THE RING FILE'S WRITE CURSOR, `(top, epoch)`: the record index through which the
/// file on disk holds THIS node's chain, and an epoch every change below `top` bumps.
/// MEASURED why (live origin and wallet node, 06:37/06:38): both ring files held 1,536 slots in place (25..1560 under head
/// 1561; 26..1561 under head 1562) and neither LINKED, so each node pulled its window from the other, and a node pulling
/// serves none (`canon_page_serve`): the fold sat at record 1562 for good and finality with it. The cursor was one
/// `AtomicU64` the saver thread STORED after its write, while a fold rewind on the node thread lowered it (`fetch_min`):
/// a rewind landing during a write was undone by the store, so the slots of the abandoned branch were never rewritten.
/// Now a write advances the cursor only when no change below it happened since its capture (the epoch it captured is
/// still the cell's); a rewind, an adopted window and a resume each lower it and bump the epoch, under one lock.
/// O1-FOOTPRINT-REVIEWED: two u64 behind one mutex, at any height.
#[derive(Default)]
pub struct CanonSaved(std::sync::Mutex<(u64, u64)>);

impl CanonSaved {
    fn cell(&self) -> std::sync::MutexGuard<'_, (u64, u64)> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    /// `(top, epoch)` now.
    #[must_use]
    pub fn get(&self) -> (u64, u64) {
        *self.cell()
    }
    /// The slots from `index` up no longer hold this node's chain: the next write rewrites them.
    pub fn lower(&self, index: u64) {
        let mut g = self.cell();
        g.0 = g.0.min(index);
        g.1 = g.1.wrapping_add(1);
    }
    /// The file holds this node's chain through `top` (a resume that read it back whole).
    pub fn set(&self, top: u64) {
        let mut g = self.cell();
        *g = (top, g.1.wrapping_add(1));
    }
    /// A write captured at `epoch` landed: the file holds the chain through `top` — unless something below changed since.
    pub fn landed(&self, epoch: u64, top: u64) {
        let mut g = self.cell();
        if g.1 == epoch {
            g.0 = top;
        }
    }
}

/// What a checkpoint writes of the canonical chain: the head, the slots, the cursor, the epoch it was captured at and the
/// top the write makes current.
pub type CanonRingCapture = (crate::persist::CanonHead, Vec<(u64, Vec<u8>)>, std::sync::Arc<CanonSaved>, u64, u64);

impl crate::node::Node {
    pub fn canon_snapshot(&self) -> CanonSnap {
        (
            self.canon_index,
            self.canon_c,
            (self.canon_decoy_seq, self.canon_bounty_seq, self.canon_theft_seq),
            (self.canon_shards.width, self.canon_shards.iter().map(|(j, s)| (j, s.c)).collect()),
            self.canon_k,
        )
    }

    /// Put the chain back to `snap`: its index, end and counters, and drop every window record at or above its index.
    pub fn canon_restore(&mut self, snap: CanonSnap) {
        let (index, c, seqs, (width, shard_ends), k) = snap;
        // ⭐ SC3/SC4: a rewind across a RESHARD (the snapshot holds another shard count, or another held set) cannot put the windows
        // back here (a split moved them, a merge dropped them): the certified re-anchor settles it, as for a rewind past the ring
        if width != self.canon_shards.width || !shard_ends.iter().map(|x| x.0).eq(self.canon_shards.keys()) {
            self.mark_spine_stale("a fold rewind crosses a reshard of the canonical chain — the certified re-anchor settles it");
            return;
        }
        self.canon_k = k;
        for (j, end) in shard_ends {
            if let Some(s) = self.canon_shards.get_mut(j) {
                s.c = end;
                if let Some(r) = s.recent.as_mut() {
                    r.truncate_from(index);
                }
            }
        }
        for s in self.canon_shards.values_mut() {
            if s.imt.is_some() {
                s.imt = s.recent.as_ref().map(|r| Self::imt_of_ring(r, index));
            }
        }
        self.canon_recent.truncate_from(index);
        self.canon_saved_top.lower(index); // the slots from here are rewritten (A-F139: a write in flight never undoes this)
        self.canon_index = index;
        self.canon_c = c;
        (self.canon_decoy_seq, self.canon_bounty_seq, self.canon_theft_seq) = seqs;
        self.canon_imt = self.canon_imt_of_window(); // ⭐ SOLSTICE V2-f: the epoch tree rewinds with the ring (the window's open-epoch tags)
    }

    /// Exclusive receipt boundary. A step can emit multiple records, including alignment records.
    /// The state immediately before the next step is the exact end of the settled step. A later
    /// snapshot would include provisional records. An absent mapping waits for the next folded
    /// boundary after a restart or adoption. No checkpoint format or undo depth changes.
    #[must_use]
    pub fn canon_settled_next(&self) -> u64 {
        self.canon_prefix_after(self.settled_fold_step())
    }

    /// Reversible open records up to the selected spending anchor. A missing
    /// exact snapshot withholds the prefix until the fold supplies one again.
    /// This read neither advances the receipt floor nor closes an epoch.
    #[must_use]
    pub fn canon_spend_ready_next(&self) -> u64 {
        self.canon_prefix_after(self.spend_ready_fold_step())
    }

    fn canon_prefix_after(&self, step: Option<u64>) -> u64 {
        let Some(fin) = step else { return 0 };
        let Some(next) = fin.checked_add(1) else { return 0 };
        self.canon_rewind.iter().find(|(o, _)| *o == next).map(|(_, snap)| snap.0)
            .or_else(|| self.canon_prefix.iter().rev().find(|(o, _)| *o == next).map(|(_, i)| *i))
            .filter(|i| *i <= self.canon_index)
            .unwrap_or(0)
    }

    /// ⛔⛔ CARRIER-CLOSE-SETTLED (lane speed5-b4, 2026-11-29; AGENTS.md §2 RELIABLE) — THE FIRST CANONICAL INDEX A REWIND CAN STILL
    /// REACH: every record below it was stepped before the oldest step the rewind ring holds ([`Self::REWIND_RETAIN`] steps), so no
    /// re-fold this node can make ever changes it (a deeper fork marks the spine stale and the certified re-anchor settles it).
    /// A wallet's carrier CLOSES an epoch (its proof, the one step that is expensive to undo) only on records below this; its open
    /// records can follow [`Self::canon_spend_ready_next`], where a re-fold is a cheap re-read.
    /// MEASURED why (bridge proof on 92d21c07, 2026-11-29): `canon_settled_next` sits `SPEND_ANCHOR_DEPTH` = 2 steps under the newest,
    /// while the rig's fold re-folded 1 to 22 records deep ("22 record(s) from ordinal 163 left the spine", n0/node.log); the operator's
    /// carrier closed epoch 0 at record 511, an 8-record re-fold from 497 rewrote it, and it restarted from record 0 on every re-fold
    /// ("0 slot(s) held, 70 pending"): no note it owned ever became spendable, and the custody bond never went out.
    /// LONG-TERM: a read of the bounded rewind ring; nothing is stored. SCALE: one scan of the ring (≤ `REWIND_RETAIN` entries).
    /// AI RESISTANT (b): a node serving a wrong bound only makes a carrier wait or re-read; every record is still checked against the
    /// carrier's own stepping. `0` while the ring holds every step since genesis (a young chain: nothing is past a rewind yet).
    #[must_use]
    pub fn canon_close_settled_next(&self) -> u64 {
        if self.canon_rewind.len() < Self::REWIND_RETAIN {
            return self.canon_rewind.front().map_or(self.canon_index, |(_, snap)| snap.0).min(self.canon_index);
        }
        self.canon_rewind.front().map_or(0, |(_, snap)| snap.0)
    }

    /// A fold step folded: keep the state before it, bounded by the rewind reach.
    pub fn canon_note_step(&mut self, fold_ordinal: u64, before: CanonSnap) {
        while self.canon_prefix.back().is_some_and(|(o, _)| *o >= fold_ordinal) {
            self.canon_prefix.pop_back();
        }
        self.canon_rewind.retain(|(o, _)| *o < fold_ordinal);
        self.canon_rewind.push_back((fold_ordinal, before));
        while self.canon_rewind.len() > Self::REWIND_RETAIN {
            if let Some((step, snap)) = self.canon_rewind.pop_front() {
                if self.canon_prefix.len() == CANON_RECENT_RECORDS {
                    self.canon_prefix.pop_front();
                }
                self.canon_prefix.push_back((step, snap.0));
            }
        }
    }

    /// ⭐ A-F114 U3 — a fold rewind from `first_evict`: the chain returns to its state before that step. A rewind below what the
    /// ring reaches cannot be restored here: the spine is marked stale and the certified re-anchor settles it (the frontier's
    /// own rule, `rewind_fold_to_common`), never a chain left past the fork.
    pub fn canon_rewind_from(&mut self, first_evict: u64) {
        while self.canon_prefix.back().is_some_and(|(o, _)| *o >= first_evict) {
            self.canon_prefix.pop_back();
        }
        let Some(pos) = self.canon_rewind.iter().position(|(o, _)| *o >= first_evict) else { return };
        let (o, snap) = self.canon_rewind[pos].clone();
        if o != first_evict && pos == 0 && canon_live() && self.canon_rewind.len() >= Self::REWIND_RETAIN {
            self.mark_spine_stale("the canonical chain's state before the fork point is past its rewind ring — the certified re-anchor settles it");
            return;
        }
        self.canon_rewind.truncate(pos);
        self.canon_restore(snap);
    }
}

impl crate::node::Node {
    /// ⭐ B4b — after a restore, hand the keeper every closed epoch this node's window still holds whole (oldest first, held, not
    /// proven), so a kept note whose next epoch closed while the node was down is extended from its own window. A kept note whose
    /// next epoch is older than the window can no longer be extended here (cons, stated: a keeper down longer than ~2 epochs).
    pub fn keeper_refill_from_ring(&self) {
        if !crate::keeper::active() {
            return;
        }
        let ep = span_chain::EPOCH_FIXED_RECORDS as u64;
        let (Some(lo), next) = (self.canon_recent.oldest(), self.canon_recent.next_index()) else { return };
        let mut close = lo - lo % ep + ep - 1;
        // ⛔ SOLSTICE M6: only a close the chain stands REWIND_RETAIN records past (the fold's feed, `node/fold.rs`, the same rule)
        while close.saturating_add(Self::REWIND_RETAIN as u64) < next {
            if let Some((_, eps)) = self.keeper_epochs_at(close) {
                for e in eps {
                    crate::keeper::hold_epoch(e); // ⭐ SC7: every shard's record of the epoch
                }
            }
            close += ep;
        }
    }

    /// ⭐⭐ U1e-i (c) — epoch `e`'s combined close as a CONSTANT-SIZE VIEW naming shard `s` and the epoch's start (the combined close
    /// before it), from the closes this node holds (`CombinedEpoch::epoch_inputs`: a node that holds or adopts every shard — today
    /// every node, under custody a merger). `None` when it does not hold them. What a keeper of shard `s` asks a peer for.
    #[must_use]
    pub fn combined_view(&self, e: u64, s: u64) -> Option<(usdm_agg::span_chain::ShardView, Lanes)> {
        let (closes, _) = self.combined.epoch_inputs(e)?;
        if closes.len() <= 1 || s as usize >= closes.len() {
            return None;
        }
        let lanes_of = |u: &[u32; 8]| -> Lanes { core::array::from_fn(|i| Fa4::from_u32(u[i])) };
        let shards: Vec<(Lanes, Lanes, Lanes)> = closes.iter().map(|(a, b, c)| (lanes_of(a), lanes_of(b), lanes_of(c))).collect();
        let start = if e == 0 { to_lanes(&genesis()) } else { lanes_of(&self.combined.ends.iter().find(|(x, _)| *x + 1 == e)?.1) };
        Some((usdm_agg::span_chain::ShardView::of(&shards, &[s])?, start))
    }

    /// ⭐ SOLSTICE SC7 (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC6/SC7") — the closed epoch at record `close` as a keeper
    /// reads it: at one shard the canonical ring's one record (its start the ring's end before the epoch); at k > 1 ONE RECORD A
    /// SHARD (shard j at j, each from that shard's own ring) carrying every shard's close (`CombinedEpoch::epoch_inputs`), their
    /// start the COMBINED close before the epoch — so a carrier proven over them follows the combined chain the judge holds.
    /// `None` when the epoch is not held whole (a shard's ring short of it, or its combined close not stepped yet).
    pub fn keeper_epochs_at(&self, close: u64) -> Option<(Lanes, Vec<usdm_agg::epoch_chain::EpochRec>)> {
        let ep = span_chain::EPOCH_FIXED_RECORDS as u64;
        let e = close / ep;
        let one = |ring: &CanonRecent| -> Option<(Digest4, usdm_agg::epoch_chain::EpochRec)> {
            let ctx = ring.epoch_ctx(close)?;
            let recs: Vec<SpanRecord> = ring.range(epoch_start(close), ep as usize).iter().map(|(i, _, t, l, _)| record(t, l, *i)).collect();
            Some((ctx.start, usdm_agg::epoch_chain::epoch_rec(&to_lanes(&ctx.start), &recs)?))
        };
        match self.combined.epoch_inputs(e) {
            Some((closes, _)) if closes.len() > 1 => {
                let lanes_of = |u: &[u32; 8]| -> Lanes { core::array::from_fn(|i| Fa4::from_u32(u[i])) };
                let shards: Vec<(Lanes, Lanes, Lanes)> = closes.iter().map(|(a, b, c)| (lanes_of(a), lanes_of(b), lanes_of(c))).collect();
                let start = if e == 0 { to_lanes(&genesis()) } else { lanes_of(&self.combined.ends.iter().find(|(x, _)| *x + 1 == e)?.1) };
                // ⭐⭐ U1e-i: ONE RECORD A SHARD THIS NODE HOLDS (shard 0 and its custodied rings — never a `?` on a shard it does not
                // hold, which emptied the whole epoch once custody was on), each carrying a constant-size VIEW of the combined close
                // naming its own shard (`span_chain::ShardView`: k, the three combined values, its side) in place of every close: a
                // closed epoch hands the keeper its held shards' records and ≈ 2 × 24 × 32 B each, never k² closes.
                let mut held: Vec<usize> = std::iter::once(0usize).chain(self.canon_shards.keys().filter(|&j| j > 0 && j < shards.len())).collect();
                held.sort_unstable(); // the keeper takes an epoch's records in shard order
                held.dedup();
                let mut out = Vec::with_capacity(held.len());
                for j in held {
                    let Some(ring) = self.shard_recent(j) else { continue };
                    let Some((_, mut rec)) = one(ring) else { continue };
                    rec.view = Some(usdm_agg::span_chain::ShardView::of(&shards, &[j as u64])?);
                    rec.tags_shard = j as u64;
                    rec.records_shard = j as u64;
                    out.push(rec);
                }
                crate::keeper::set_custody(shards.len() as u64, out.iter().map(|r| r.tags_shard).collect());
                Some((start, out))
            }
            // ⛔ U1e-i (c), read 2026-11-24: at k > 1 an epoch whose closes this node does not hold (custody on, the shards it does not
            // adopt) has NO one-shard reading — shard 0's ring alone is not the combined chain, and a keeper proof over it is refused.
            // Nothing is handed the keeper until the epoch's view reaches this node (row U1e-i (c)); the one-shard chain is today's.
            // ⭐⭐ U1e-i (c): its held shards' VIEWS from peers that hold the closes (`keeper::view_of`, asked by the runtime's
            // maintenance pass, `NodeRuntime::request_keeper_views`), else the close is wanted and nothing is handed yet
            _ if self.k_of_epoch(e) > 1 => {
                let k = self.k_of_epoch(e);
                let mut held: Vec<usize> = std::iter::once(0usize).chain(self.canon_shards.keys().filter(|&j| j > 0 && (j as u64) < k)).collect();
                held.sort_unstable();
                held.dedup();
                let mut out = Vec::with_capacity(held.len());
                let mut start = None;
                for j in held {
                    let Some((view, st)) = crate::keeper::view_of(e, j as u64) else {
                        crate::keeper::want_views(close);
                        return None;
                    };
                    let Some((_, mut rec)) = self.shard_recent(j).and_then(|r| one(r)) else { continue };
                    rec.view = Some(view);
                    rec.tags_shard = j as u64;
                    rec.records_shard = j as u64;
                    start = Some(st);
                    out.push(rec);
                }
                crate::keeper::set_custody(k, out.iter().map(|r| r.tags_shard).collect());
                crate::keeper::views_done(close);
                Some((start?, out))
            }
            _ => {
                let (start, rec) = one(&self.canon_recent)?;
                Some((to_lanes(&start), vec![rec]))
            }
        }
    }

    /// ⭐ A-F114 U5 — what a checkpoint writes of the canonical chain, captured under the lock: the head, the slots of every
    /// record new or rewound since the last write that succeeded, the saved-top cell and the top this write makes current.
    /// `None` before the network upgrade (nothing is written on today's chain).
    pub fn capture_canon_ring(&self) -> Option<CanonRingCapture> {
        if !canon_live() {
            return None;
        }
        let fill = self.canon_fill.as_ref().map(|f| f.state);
        let (from, epoch) = self.canon_saved_top.get();
        let slots: Vec<(u64, Vec<u8>)> = if fill.is_some() {
            Vec::new()
        } else {
            self.canon_recent
                .range(from, usize::MAX)
                .iter()
                .filter_map(|(i, c, t, l, sc)| crate::persist::canon_slot(&(*i, *c, t.as_ref().clone(), l.as_ref().clone(), *sc)).map(|b| (*i, b)))
                .collect()
        };
        let head = (
            self.canon_index,
            self.canon_c,
            self.canon_missing,
            (self.canon_decoy_seq, self.canon_bounty_seq, self.canon_theft_seq),
            fill,
            self.canon_rewind.iter().cloned().collect(),
            self.da_ord_top_for_canon(),
            self.canon_recent.window_digest(),
        );
        Some((head, slots, std::sync::Arc::clone(&self.canon_saved_top), epoch, if fill.is_some() { 0 } else { self.canon_index }))
    }

    /// ⭐ A-F114 U5 — resume the canonical chain from its ring file. The run read back must link record to record and end at
    /// the head's end, and reach the judged window (or the chain's start); otherwise the window is pulled from a peer
    /// against this node's own head (each record checked link by link back from it). The head was captured at a fold top: a
    /// head AHEAD of the resumed checkpoint is rolled back by its rewind ring; one BEHIND it cannot be brought forward here,
    /// so the spine is marked stale and the certified re-anchor settles it.
    /// What it trusts: this node's own resume point, exactly as the checkpoint beside it is trusted (the same kind of file,
    /// written in the same capture). The records are re-linked here, never taken on the file's word, and nothing read here
    /// is served to another node as authority: a joiner pulls a window and checks each record against a VOUCHED end.
    /// O1-INFINITY-REVIEWED: the read is one file of exactly CANON_RING_SLOTS fixed-width slots (~25 MB) and a head of a few KB; its size, its read time and the RAM it fills are f(CANON_RING_SLOTS, CANON_SLOT_BYTES), constants, at height 0 or 10^9 — never the chain's length, the spends or the notes.
    /// ⭐ SOLSTICE SC3b — RESUME EVERY SHARD CHAIN j ≥ 1 the open epoch's k names (`canon_k`, restored first), each from its own
    /// ring file: the run must link record to record and end at its head's end AT THIS NODE'S RECORD INDEX (lockstep: one index for
    /// all shards) — the same trust as shard 0's ring file (this node's own resume point, re-linked, never served as authority).
    /// Its open epoch's tag tree is rebuilt from its records (their admitted tags in order: what the fold inserted). A shard that
    /// does not resume this way keeps only its end and follows by its span proofs (SC5 (d)); nothing stalls. SCALE: k ring files.
    pub fn restore_shard_rings(&mut self, snapshot: &std::path::PathBuf) {
        let ep = span_chain::EPOCH_FIXED_RECORDS as u64;
        let k = self.k_of_epoch(self.canon_index / ep) as usize;
        if k <= 1 {
            return;
        }
        // ⭐ U1e-d3c: only the shards this node custodies can have a ring file of its own — its custody run, O(held), never a probe
        // a shard of the width
        let mut shards = ShardMap::new(k);
        let log = 63 - (k as u64).next_power_of_two().leading_zeros();
        let (start, count) = if usdm_ledger::chain_timing::PARTS_TO_CUSTODIANS { self.custodied_tag_shards(log) } else { (0, k) };
        let mut run_shards: Vec<usize> = (0..count.min(k)).map(|i| (start + i) % k).filter(|j| *j != 0).collect();
        run_shards.sort_unstable();
        for j in run_shards {
            let mut sh = ShardChain::default();
            if let Some(((index, c), run)) = crate::persist::load_shard_ring(snapshot, j) {
                let refs: Vec<(u64, Digest4, &[[u8; 32]], &[Digest4])> = run.iter().map(|(i, e, t, l, _)| (*i, *e, t.as_slice(), l.as_slice())).collect();
                let linked = index == self.canon_index && links(None, &refs, false) && run.last().is_some_and(|e| e.0 + 1 == index && e.1 == c);
                sh.c = Some(c); // this node's own resume point (the trust shard 0's ring file has)
                if linked {
                    let mut ring = CanonRecent::default();
                    let mut imt = usdm_agg::epoch_imt::EpochImt::new();
                    let open = index - index % ep;
                    for (i, e, t, l, sc) in run {
                        if i >= open {
                            for tag in &t {
                                imt.insert(&tag_lanes(tag));
                            }
                        }
                        ring.push(i, e, std::sync::Arc::new(t), std::sync::Arc::new(l), sc);
                    }
                    sh.recent = Some(ring);
                    sh.imt = Some(imt);
                } else {
                    // DIGITAL-CASH-PRIVACY-REVIEWED: a shard index only.
                    eprintln!("[resume] ⛔ shard {j}'s ring file does not link to record {} — it follows by its span proofs", self.canon_index);
                }
                shards.insert(j, sh); // a shard with a ring file of this node's own: held (folded when it linked)
            }
        }
        let held: Vec<usize> = shards.keys().collect();
        self.canon_shards = shards;
        let mut saved = self.canon_shard_saved.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        saved.clear();
        for j in held {
            saved.insert(j, self.canon_index);
        }
    }

    pub fn restore_canon_ring(&mut self, snapshot: &std::path::PathBuf) -> bool {
        let Some((head, run)) = crate::persist::load_canon_ring(snapshot) else { return false };
        let (index, c, missing, seqs, fill, rewind, fold_top, window) = head;
        self.canon_missing = missing;
        // ⭐ A-F139 — THE RING'S OWN LINKED PART, BEFORE ANY PEER IS ASKED. The run links record to record up to its first
        // break (`linked_len`); a state the head's rewind ring names (the chain before a recent fold step) that this linked
        // part reaches and ends at is a state this node held, so it resumes there and RE-FOLDS the steps after it from its
        // own blocks (`canon_resume_rewind`, taken by the fold's next pass), never waiting on a window pull a peer that is
        // pulling too can never serve (MEASURED live 06:38: both nodes pulling, the fold at 1562 for good). A head written
        // while a pull ran (fill) after such a resume carries that same rewind ring, so it recovers the same way; a pull
        // after a genuine adopt carries none (`adopt_certified_canon` clears it) and pulls as before.
        // S-WAIT: the pull stays only for a node with nothing of its own to stand on — a fresh joiner, whose peers hold it.
        // ⭐ MERGE (A-F139 × B1, lane speed5-b4 2026-11-25): "links" is the lane's link rule (`links`: every record step, and the
        // span and epoch steps at their closes), never a record step alone, which no span close passes under B1
        let refs: Vec<(u64, Digest4, &[[u8; 32]], &[Digest4])> = run.iter().map(|(i, e, t, l, _)| (*i, *e, t.as_slice(), l.as_slice())).collect();
        let linked_len = linked_prefix_len(&refs);
        let whole = linked_len == run.len() && run.last().map_or(index == 0, |e| e.0 + 1 == index && e.1 == c);
        // ⭐ A-F139 — and the run's linked SUFFIX that ends at the head's own end: the records after a stale stretch (a write a
        // rewind undid leaves the abandoned branch's slots in the middle; every slot written after it is this node's chain and
        // links to the head). MEASURED live 07:07 (origin, ring 25..1560 under head 1561): no rewind state was reached, so the
        // break is older than the rewind ring — the suffix is what the file still holds of the chain.
        let suffix_len = if run.last().is_some_and(|e| e.0 + 1 == index && e.1 == c) {
            refs.len() - linked_suffix_start(&refs)
        } else {
            0
        };
        let reach_of = |n: usize, at: u64| (n as u64) >= at.min(CANON_RECENT_RECORDS as u64);
        // ⭐ A-F139b — THE LINKED SUFFIX FIRST, FOR EVERY HEAD (a pull's included): records that step one into the next and end at
        // the head's own end ARE the chain's records (a forged one needs a Poseidon2 collision — the same test a pulled page passes,
        // `CanonFill::take`), and their scores are bound by the window digest the head vouches (a pull's vouched state's, else this
        // node's own at capture). MEASURED why (origin 07:23, binary a2136436): the head written while the first fix's pull ran had
        // an empty rewind ring, so the resume took it for a joiner's and pulled again — from a peer that was pulling too.
        let vouched = fill.map_or(window, |s| s.window);
        let from_suffix = (suffix_len > 0 && reach_of(suffix_len, index))
            .then(|| {
                let mut w = CanonRecent::default();
                for (i, e, t, l, sc) in run.iter().skip(run.len() - suffix_len) {
                    w.push(*i, *e, std::sync::Arc::new(t.clone()), std::sync::Arc::new(l.clone()), *sc);
                }
                w
            })
            .filter(|w| w.window_digest() == vouched);
        if !whole || fill.is_some() {
            // DIGITAL-CASH-PRIVACY-REVIEWED: counts, the chain's own record indexes and one boolean only.
            eprintln!(
                "[resume] A-F139: ring {} record(s) {:?}..{:?} under head {index}: {linked_len} link from its start, {suffix_len} back \
                 from the head's end (from record {:?}); the judged window needs {}; suffix window digest {}; rewind ring {} state(s); \
                 pull under way {}",
                run.len(),
                run.first().map(|e| e.0),
                run.last().map(|e| e.0),
                run.len().checked_sub(suffix_len).and_then(|k| run.get(k)).map(|e| e.0),
                index.min(CANON_RECENT_RECORDS as u64),
                if from_suffix.is_some() { "matches the head's" } else { "absent or not the head's" },
                rewind.len(),
                fill.is_some()
            );
        }
        if from_suffix.is_none() {
            if let Some(state) = fill.filter(|_| rewind.is_empty()) {
                self.adopt_certified_canon(state);
                eprintln!("[resume] canonical chain: a window pull to record {} resumes", state.index);
                return true;
            }
        }
        // the newest rewind state the linked part ends at: `(records kept, position in the rewind ring)`
        let recover = if from_suffix.is_some() {
            None
        } else {
            rewind.iter().enumerate().rev().find_map(|(pos, (_, (at, end, ..)))| {
                if *at == 0 {
                    return (*end == genesis()).then_some((0usize, pos));
                }
                let first = run.first()?.0;
                let p = usize::try_from((*at - 1).checked_sub(first)?).ok()?;
                (p < linked_len && run[p].1 == *end && reach_of(p + 1, *at)).then_some((p + 1, pos))
            })
        };
        self.canon_index = index;
        self.canon_c = c;
        (self.canon_decoy_seq, self.canon_bounty_seq, self.canon_theft_seq) = seqs;
        self.canon_recent = CanonRecent::default();
        self.canon_prefix.clear();
        self.canon_rewind = rewind.iter().cloned().collect();
        let mut fold_top = fold_top;
        if let Some(w) = from_suffix {
            self.canon_recent = w;
            if whole {
                self.canon_saved_top.set(index);
                // DIGITAL-CASH-PRIVACY-REVIEWED: counts and the chain's own record index only.
                eprintln!("[resume] canonical chain at record {index} ({} records from the ring file)", self.canon_recent.len());
            } else {
                self.canon_saved_top.set(0); // every slot is rewritten at the next checkpoint (the stale stretch with them)
                // DIGITAL-CASH-PRIVACY-REVIEWED: counts and the chain's own record index only.
                eprintln!("[resume] A-F139: canonical chain at record {index} from the ring file's linked suffix ({} records) — no peer asked", self.canon_recent.len());
            }
        } else if let Some((keep, pos)) = recover {
            let (o, snap) = rewind[pos].clone();
            let at = snap.0;
            for (i, e, t, l, sc) in run.into_iter().take(keep) {
                self.canon_recent.push(i, e, std::sync::Arc::new(t), std::sync::Arc::new(l), sc);
            }
            // ⭐ MERGE (A-F139 × SC2/SC3): the WHOLE state before fold step `o` — index, end, counters, every shard's end and the
            // shard-count ring — through the one restore every rewind uses (`canon_restore`), never three of its fields by hand
            self.canon_restore(snap);
            self.canon_rewind.truncate(pos);
            self.canon_saved_top.set(at); // the slots from `at` up are rewritten as the re-fold steps them
            fold_top = o.saturating_sub(1); // the state before fold step `o` is the chain at fold `o − 1`
            // DIGITAL-CASH-PRIVACY-REVIEWED: counts and the chain's own record and fold indexes only.
            eprintln!(
                "[resume] A-F139: {linked_len} of the ring file's records link (head {index}); kept {keep}, resumed at record \
                 {at}, the state before fold step {o} — the steps after it re-fold from this node's own blocks, no peer asked"
            );
        } else if let Some(state) = fill {
            self.canon_rewind.clear();
            self.adopt_certified_canon(state);
            eprintln!("[resume] canonical chain: a window pull to record {} resumes (the ring file reaches no rewind state)", state.index);
            return true;
        } else {
            let state = CanonState { index, c: digest_bytes(&c), window, seqs, k: self.canon_k, shards_digest: [0; 32] }; // ⭐ SC2: as persisted (SC3b: the shards resume from their own files)
            let rw = std::mem::take(&mut self.canon_rewind);
            self.adopt_certified_canon(state);
            self.canon_rewind = rw;
            eprintln!("[resume] ⛔ canonical chain: the ring file does not hold a linked window to record {index} — pulled from a peer");
        }
        let top = self.da_ord_top_for_canon();
        if fold_top > top {
            self.canon_rewind_from(top.saturating_add(1));
            eprintln!("[resume] canonical chain captured at fold {fold_top}, the checkpoint at {top}: rolled back");
        } else if fold_top < top && self.canon_fill.is_none() {
            // ⭐ A-F139 — the chain this node holds stands at fold `fold_top`, the checkpoint further on: the fold re-folds
            // the steps after it from this node's own blocks (the fold's own rewind rule, `rewind_fold_to_common`, which
            // fails closed to the certified re-anchor when it cannot derive the prefix), never a peer asked first.
            self.canon_resume_rewind = Some(fold_top.saturating_add(1));
            eprintln!("[resume] canonical chain at fold {fold_top}, the checkpoint at {top}: the fold re-folds from step {}", fold_top + 1);
        } else if fold_top < top {
            self.mark_spine_stale("the canonical chain on disk is older than the checkpoint — the certified re-anchor settles it");
        }
        true
    }
}
