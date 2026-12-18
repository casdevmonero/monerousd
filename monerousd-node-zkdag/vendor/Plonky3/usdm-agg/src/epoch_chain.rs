// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol. It is NOT part of the Monero Project. Licensed under the Apache
// License, Version 2.0; see the LICENSE and NOTICE files at the repository root.
//! ⭐ PERFECT-CHAIN B4b — THE CARRIER'S EPOCH CHAIN (docs/PERFECT-CHAIN-B4-DELEGATION-DEEP-AUDIT-20261123.md).
//!
//! READ why (the audit's layer 1): ~95 % of the span form's epoch leaf (`span_chain::span_leaf_builder`, 8.30 s, u7) is the
//! record chain, 512 record steps of four permutations each, which no carrier needs: absence needs the epoch's TAGS and
//! creation needs its records' output LEAVES. So a carrier follows a chain of ONE step an epoch:
//!
//! `G' = sponge(G ‖ E ‖ W ‖ c'' ‖ span_aux(32·e))`
//!
//! and `G'` IS the canonical record chain's value at the epoch's close (the node's `canon_chain::step_record` takes this step
//! at every epoch's last record, after its span step). So a node derives `G` from the records it already holds and
//! persists (the previous close's end, the epoch's tags and leaves), a joiner's vouched window carries it, and the door's
//! end check is unchanged: a carrier's end is the record end of a record that closes an epoch.
//! * `c''` — the record chain after the epoch's last record and its span step: what binds the records' own order and
//!   contents into the close. A carrier takes it as a witness per epoch (it never re-proves the record chain).
//!
//! * `E` — ⭐ SC6b (A-F132): the root `I_end` of the epoch's TAG TREE, the indexed tree the fold itself keeps ([`epoch_tree`]:
//!   its tags inserted in canonical order), so every span proof proves it; a note is absent from the whole epoch by ONE
//!   low-leaf step (`epoch_imt::emit_absent`). (Before SC6b: `SortedSpan::build_epoch`'s root, which no proof states.)
//! * `W` — the epoch's record-leaf root (`span_chain::window_root` over its 512 `L_i`, B1b's tree): a note made in the
//!   epoch walks [`TAIL_DEPTH`] levels from its leaf to `W`.
//! * the aux is the epoch's first span aux, so `epoch_tag::emit_tag` reads the epoch's words from it unchanged.
//!
//! A LEAF covers up to [`LEAF_EPOCHS`] consecutive epochs (a fixed shape; the slots after the last are laid with real
//! values that the chain does not absorb, so a leaf never says how many epochs it holds). Its statement is the family's
//! (`abs_io(list, G_start, G_end, F_start, F_end)`): merge, reshape, the wrapper and the door keep their shape.
//!
//! SOUND: `E` and `W` enter only through `G`, and a carrier's end must be a `G` the node holds (it computes `G` itself from
//! the records it folded), so a tag left out or a leaf put in needs a Poseidon2 collision. Absence is laid for every
//! entry over every active epoch, created or not: an entry's epoch tag cannot appear before its note exists (a preimage),
//! and an empty entry's is a domain image. A carrier that ASSUMED its note made (`F_start = 1`) never spends (A-F119, the
//! wrapper's start-bit rule).
//! SCALE: per slot one sponge (4 blocks), two tag compressions and one low-leaf step of `epoch_imt::IMT_DEPTH`; per entry one
//! walk of [`TAIL_DEPTH`]. Nothing grows with the epoch's tags, the height or the bonded set.
//! AI RESISTANT: (a) — a proof every node checks; a lying prover meets a failed constraint or an end no node holds.
//! §9.6: not a door — the family's leaf program; its door is the wrapper's (`absence_u::verify_spend`), unchanged.

use p3_field::PrimeCharacteristicRing;
use usdm_decider::hiding_decider::Fa4;

use crate::absence_ssa::{abs_io, base, bit, nfs_digest, Entry, Lanes};
use crate::sorted_span::Absence;
use crate::span_chain::{bucket_path, bucket_root, combine_tags, span_aux, tail_path, BUCKET_DEPTH, EPOCH_FIXED_RECORDS, EPOCH_FIXED_SPANS, TAIL_DEPTH};
use crate::ssa::{Addr, Builder, Ext, RATE};
use crate::tree_ssa::{sponge_addrs, sponge_words};

/// Epochs one carrier leaf covers: a fixed shape, chosen so the leaf stays inside the family's 2^15 rows. MEASURED why
/// (the batch measurement, 2026-11-23, lane speed5-b4 2318952c): at 32 slots the leaf laid ~32 × 2 PRODUCTION compressions
/// (`epoch_tag::emit_tag`, `prod_perm_ssa`: ~7,800 multiply-adds each, ~1,950 rows), past 2^15, the family grew and every
/// spend wrapper over it no longer fit its wire (`prove_spend` → None in u8, t9, t10). At 4 slots: 8 compressions ≈ 15.6k
/// rows plus four absence steps, inside 2^15 (asserted by `b4b_a_four_epochs_in_one_leaf`). A wallet back from away does
/// not prove these leaves: its keeper does (`keeper.rs`), and the wallet does one relabel and one merge.
/// cons: a carrier proves one leaf (and one merge) per 4 epochs (~1/4 of the span form's per-epoch leaves).
pub const LEAF_EPOCHS: usize = 4; // PRODUCTION-SCALE-REVIEWED: the production leaf's slot count, bounded by the family's 2^15 rows (MEASURED above)

/// One closed epoch as the carrier chain reads it: its index, every tag its records carry (any order), each of its
/// [`EPOCH_FIXED_RECORDS`] records' output leaves in record order, and `c''`, the record chain after its last record's span
/// step (from the epoch's start value): [`pre_close`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpochRec {
    pub epoch: u64,
    pub tags: Vec<Lanes>,
    pub records: Vec<Vec<Lanes>>,
    pub c_pre: Lanes,
    /// ⭐ the epoch's `W` when `records` is not held (a keeper's epoch: its entries are never created, so it keeps only the
    /// tags, `W` and `c''`). `None`: computed from `records`.
    pub w: Option<Lanes>,
    /// ⭐ B4 layer 7 — a BUCKET KEEPER's epoch ([`LightEpoch`]): no tags at all, the epoch's sorted root and the adjacent pairs
    /// that span one bucket. `None` on every full epoch.
    pub light: Option<LightEpoch>,
    /// ⭐ SOLSTICE SC6c (a′) — EVERY shard's close of this epoch, `(I_end, W, c'')` in shard order (`CombinedEpoch::epoch_inputs`);
    /// EMPTY: one shard, this record's own values. `serde(default)`, LAST three.
    #[serde(default)]
    pub shards: Vec<(Lanes, Lanes, Lanes)>,
    /// the shard this record's TAGS are (its entries' bucket's), 0 at one shard
    #[serde(default)]
    pub tags_shard: u64,
    /// the shard its RECORDS are (a creation's: the paying part's), 0 at one shard
    #[serde(default)]
    pub records_shard: u64,
    /// ⭐ SC7 — OTHER shards' epoch data a multi-slot list needs: `(shard, its tags, its records)` for each shard an entry's tags
    /// or a creation are on beyond `tags_shard` / `records_shard` (empty at one shard, and for a one-entry keeper's list).
    #[serde(default)]
    pub more: Vec<(u64, Vec<Lanes>, Vec<Vec<Lanes>>)>,
    /// ⭐⭐ U1e-i — the epoch's combined close as a CONSTANT-SIZE VIEW (`span_chain::ShardView`: k, the three combined values, the
    /// sides of the shards this record reads) in place of `shards`' every close: what a keeper of some shards holds, so a closed
    /// epoch costs it its own shards' records and ≈ 2 × 24 × 32 B, never k closes. `None`: `shards` (or one shard) is the source.
    #[serde(default)]
    pub view: Option<crate::span_chain::ShardView>,
}

/// ⭐⭐ U1e-i — A SLOT's COMBINED CLOSE as the carrier leaf reads it: from every shard's close (`EpochRec::shards`, one shard its own)
/// or from a constant-size view (`EpochRec::view`). One reader, so the leaf never reaches past what a view names.
#[derive(Clone)]
pub enum SlotCloses {
    Full(Vec<(Lanes, Lanes, Lanes)>),
    View(crate::span_chain::ShardView),
}

impl SlotCloses {
    /// The shard count.
    #[must_use]
    pub fn k(&self) -> usize {
        match self {
            Self::Full(c) => c.len(),
            Self::View(v) => usize::try_from(v.k).unwrap_or(0),
        }
    }

    /// The three combined values `(bucket_root(I_end), bucket_root(W), combine_tags(c''))`.
    #[must_use]
    pub fn comb(&self) -> Option<(Lanes, Lanes, Lanes)> {
        match self {
            Self::Full(c) => {
                let col = |f: fn(&(Lanes, Lanes, Lanes)) -> Lanes| c.iter().map(f).collect::<Vec<_>>();
                Some((bucket_root(&col(|x| x.0))?, bucket_root(&col(|x| x.1))?, combine_tags(&col(|x| x.2))?))
            }
            Self::View(v) => Some((v.comb_i, v.comb_w, v.comb_c)),
        }
    }

    /// Shard `s`'s `I_end` and the path of bucket `b` (in shard s) to the combined `I_end`.
    #[must_use]
    pub fn i_path(&self, s: u64, b: usize) -> Option<(Lanes, Vec<Lanes>)> {
        match self {
            Self::Full(c) => {
                let ies: Vec<Lanes> = c.iter().map(|x| x.0).collect();
                Some((*ies.get(usize::try_from(s).ok()?)?, bucket_path(&ies, b)?))
            }
            Self::View(v) => {
                let x = v.side(s)?;
                Some((x.i_end, crate::span_chain::bucket_path_of_shard(&x.i_end, self.k(), &x.i_sib)?))
            }
        }
    }

    /// A shard this source names (shard 0 for every close; a view's first side): what an entry NOT created in the slot walks (the
    /// circuit checks that walk only for a creation, `created ⇒ …`, and that its bucket is real).
    #[must_use]
    pub fn any_shard(&self) -> u64 {
        match self {
            Self::Full(_) => 0,
            Self::View(v) => v.sides.first().map_or(0, |x| x.shard),
        }
    }

    /// Shard `s`'s `W` and the path of bucket `b` (in shard s) to the combined `W`.
    #[must_use]
    pub fn w_path(&self, s: u64, b: usize) -> Option<(Lanes, Vec<Lanes>)> {
        match self {
            Self::Full(c) => {
                let ws: Vec<Lanes> = c.iter().map(|x| x.1).collect();
                Some((*ws.get(usize::try_from(s).ok()?)?, bucket_path(&ws, b)?))
            }
            Self::View(v) => {
                let x = v.side(s)?;
                Some((x.w, crate::span_chain::bucket_path_of_shard(&x.w, self.k(), &x.w_sib)?))
            }
        }
    }
}

/// ⭐⭐ PERFECT-CHAIN B4 layer 7 (docs/PERFECT-CHAIN-B4-DELEGATION-DEEP-AUDIT-20261123.md) — WHAT A BUCKET KEEPER KEEPS OF AN
/// EPOCH for a note received while its wallet was away: the epoch's sorted root `E`, every ADJACENT PAIR of the sorted tree from
/// the leaf before the bucket's run to its last leaf (`sorted_span::Absence`: both leaves at positions `pos`, `pos + 1`, both
/// paths), and, in the note's creation epoch, its creation walk to `W`. Any key of the bucket that is not a leaf lies strictly
/// between one pair, so the note's owner — who alone computes its tag — proves its absence with the ordinary absence step
/// against `E`: no new circuit, and the keeper never learns the tag. A pair the keeper withholds costs liveness only (the
/// owner asks another of its keepers); a pair it forges fails its path to `E`. SCALE: ≈ m + 1 pairs (m ≈ 16 tags a bucket an
/// epoch, constant by the cover) × two depth-18 paths ≈ 20 KB an epoch per covered note.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LightEpoch {
    pub e_root: Lanes,
    /// ⭐ SC6b — the bucket's run in the epoch TAG TREE (`epoch_imt::EpochImt::run_spanning`): its leaves with their paths under
    /// `e_root` (the close's I_end).
    pub run: Vec<crate::epoch_imt::AbsentWitness>,
    /// The creation walk in this epoch: `(the walk's index bits, its TAIL_DEPTH siblings)`, as `tail_path` gives them.
    pub walk: Option<(u64, Vec<Lanes>)>,
}

impl EpochRec {
    /// `W`: the held root, or the records'.
    #[must_use]
    pub fn w_root(&self) -> Option<Lanes> {
        self.w.or_else(|| records_root(&self.records))
    }

    /// ⭐ SC6c — this record's own tag tree root: a keeper's held root, or its tags'.
    #[must_use]
    pub fn tag_root(&self) -> Option<Lanes> {
        match &self.light {
            Some(l) => Some(l.e_root),
            None => epoch_root(&self.tags),
        }
    }

    /// ⭐ SC6c — every shard's close of the epoch (`shards`, or this record's own at one shard). `None` past a bound, or when the
    /// shards' list does not hold this record's own tag root at its tags' shard (a record that is not the shard it says).
    #[must_use]
    pub fn closes(&self) -> Option<Vec<(Lanes, Lanes, Lanes)>> {
        if self.shards.is_empty() {
            return Some(vec![(self.tag_root()?, self.w_root()?, self.c_pre)]);
        }
        let own = self.tag_root()?;
        (self.shards.get(self.tags_shard as usize).map(|x| x.0) == Some(own)).then(|| self.shards.clone())
    }

    /// ⭐⭐ U1e-i — the slot's combined close for the carrier leaf: this record's VIEW when it carries one (its own tags' shard named
    /// with this record's own tag root, and every side walking to its combined values), else every close ([`Self::closes`]).
    #[must_use]
    pub fn slot_closes(&self) -> Option<SlotCloses> {
        match &self.view {
            Some(v) => {
                let own = self.tag_root()?;
                (v.side(self.tags_shard).is_some_and(|x| x.i_end == own) && v.holds()).then(|| SlotCloses::View(v.clone()))
            }
            None => self.closes().map(SlotCloses::Full),
        }
    }
}

/// ⭐ SOLSTICE SC6c (a′) — THE CLOSE over k shards' closes: `epoch_step_of(G, bucket_root(I_end_j), bucket_root(W_j),
/// combine_tags(c''_j), e)`. At one shard it is that shard's own close in bucket form, so the canonical chain IS the combined
/// chain at every k (one definition; [`close_single`]). `None` unless k is a power of two ≤ 2^13.
#[must_use]
pub fn combined_close(g: &Lanes, closes: &[(Lanes, Lanes, Lanes)], epoch: u64) -> Option<Lanes> {
    let col = |f: fn(&(Lanes, Lanes, Lanes)) -> Lanes| closes.iter().map(f).collect::<Vec<_>>();
    let (ie, w, cp) = (bucket_root(&col(|x| x.0))?, bucket_root(&col(|x| x.1))?, combine_tags(&col(|x| x.2))?);
    Some(epoch_step_of(g, &ie, &w, &cp, epoch))
}

/// ⭐ SC7 — the shard of bucket `beta` among `k` (a power of two): the one rule, `shard_imt::shard_of_lane0`.
#[must_use]
pub fn shard_of_bucket(beta: u64, k: usize) -> u64 {
    // ⭐ U1: an entry's β is its note's KEY WORD (the tag's lane 0 itself)
    crate::shard_imt::shard_of_lane0(beta, k.max(1).trailing_zeros()) as u64
}

impl EpochRec {
    /// ⭐ SC7 — shard `s`'s tags of this epoch: this record's own (`tags_shard`), or one of `more`.
    #[must_use]
    pub fn tags_of(&self, s: u64) -> Option<&[Lanes]> {
        if s == self.tags_shard {
            return Some(&self.tags);
        }
        self.more.iter().find(|m| m.0 == s).map(|m| m.1.as_slice())
    }

    /// ⭐ SC7 — every records list this epoch carries, with its shard: this record's (`records_shard`), then `more`'s.
    #[must_use]
    pub fn records_by_shard(&self) -> Vec<(u64, &[Vec<Lanes>])> {
        let mut v = vec![(self.records_shard, self.records.as_slice())];
        v.extend(self.more.iter().filter(|m| !m.2.is_empty()).map(|m| (m.0, m.2.as_slice())));
        v
    }
}

/// ⭐ SC6c — one shard chain's own close (k = 1's [`combined_close`]): the form every single chain closes in.
#[must_use]
pub fn close_single(g: &Lanes, i_end: &Lanes, w: &Lanes, c_pre: &Lanes, epoch: u64) -> Lanes {
    combined_close(g, &[(*i_end, *w, *c_pre)], epoch).expect("one shard combines")
}

impl EpochRec {

    /// The same epoch without its records' leaves (`W` kept): what a keeper holds.
    #[must_use]
    pub fn without_leaves(&self) -> Option<Self> {
        Some(Self {
            epoch: self.epoch,
            tags: self.tags.clone(),
            records: Vec::new(),
            c_pre: self.c_pre,
            w: Some(self.w_root()?),
            light: None,
            shards: self.shards.clone(),
            tags_shard: self.tags_shard,
            records_shard: self.records_shard,
            more: Vec::new(),
            view: self.view.clone(),
        })
    }

    /// ⭐ B4 layer 7 — this epoch as a BUCKET KEEPER keeps it for bucket `beta`: the sorted root, every adjacent pair spanning the
    /// bucket's keys (lane 0 = `β · 2^BUCKET_SHIFT`, the sort key's top 24 bits), and, when `walk_at = (record, position)` names
    /// the note's creation here, its walk to `W`. `None` past the epoch's bound or a position past its record.
    #[must_use]
    pub fn bucket_light(&self, beta: u64, walk_at: Option<(usize, usize)>) -> Option<Self> {
        let tree = epoch_tree(&self.tags)?;
        let top = u128::from(beta) << usdm_decider::whir_rec_block::BUCKET_SHIFT;
        let shift = 3 * crate::sorted_span::KEY_LANE_BITS;
        let (lo, hi) = (top << shift, (top + (1 << usdm_decider::whir_rec_block::BUCKET_SHIFT)) << shift);
        let walk = match walk_at {
            Some((r, p)) => Some(tail_path(&self.records, r, p)?),
            None => None,
        };
        Some(Self {
            epoch: self.epoch,
            tags: Vec::new(),
            records: Vec::new(),
            c_pre: self.c_pre,
            w: Some(self.w_root()?),
            light: Some(LightEpoch { e_root: tree.root(), run: tree.run_spanning(lo, hi), walk }),
            shards: self.shards.clone(),
            tags_shard: self.tags_shard,
            records_shard: self.records_shard,
            more: Vec::new(),
            view: self.view.clone(),
        })
    }
}

/// `c''` of an epoch: the record chain from `start` (the epoch's start value, the previous close's `G`) over its records'
/// record steps and span steps, before its close (`span_chain`'s steps, each span in turn). `None` unless `recs` is one
/// whole aligned epoch.
#[must_use]
pub fn pre_close(start: &Lanes, recs: &[crate::span_chain::SpanRecord]) -> Option<Lanes> {
    crate::span_chain::step_epoch(start, recs)
}

/// The epoch an epoch's records make, read for the carrier chain: tags, leaves and `c''` from `start`.
#[must_use]
pub fn epoch_rec(start: &Lanes, recs: &[crate::span_chain::SpanRecord]) -> Option<EpochRec> {
    let c_pre = pre_close(start, recs)?;
    Some(EpochRec {
        epoch: recs[0].index / EPOCH_FIXED_RECORDS as u64,
        tags: recs.iter().flat_map(|r| r.tags.iter().copied()).collect(),
        records: recs.iter().map(|r| r.leaves.clone()).collect(),
        c_pre,
        w: None,
        light: None,
        shards: Vec::new(),
        tags_shard: 0,
        records_shard: 0,
        more: Vec::new(),
        view: None,
    })
}

/// The aux the chain absorbs for epoch `e`: its first span's.
#[must_use]
pub fn epoch_aux(e: u64) -> Lanes {
    span_aux(e * EPOCH_FIXED_SPANS as u64)
}

/// ⭐ SOLSTICE SC6b (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md A-F132) — THE EPOCH'S TAG TREE: its tags inserted in CANONICAL
/// order (records in order, items in order — the order the fold inserts them, `span_fold_ssa::fold_block_native`) into the
/// indexed tree the fold itself keeps (`epoch_imt::EpochImt`), so its root IS the fold's tree at the close, proven per record by
/// every span proof. `None` for a repeated tag or past the tree's bound (an epoch's admitted tags are distinct by first-wins).
#[must_use]
pub fn epoch_tree(tags: &[Lanes]) -> Option<crate::epoch_imt::EpochImt> {
    let mut t = crate::epoch_imt::EpochImt::new();
    t.insert_all(tags)?; // BULK-IMT: exactly the one-by-one inserts' tree, at ≈ 2 hashes a tag instead of 38
    Some(t)
}

/// `I_end` (was `E`, the sorted root, before SC6b): the epoch's tag tree root ([`epoch_tree`]). FORMAT.
#[must_use]
pub fn epoch_root(tags: &[Lanes]) -> Option<Lanes> {
    epoch_tree(tags).map(|t| t.root())
}

/// `W`: the epoch's record-leaf root over its records' `L_i`. `None` unless it holds exactly one epoch's records.
#[must_use]
pub fn records_root(records: &[Vec<Lanes>]) -> Option<Lanes> {
    if records.len() != EPOCH_FIXED_RECORDS {
        return None;
    }
    crate::span_chain::RecordRoots::new(records)?.full_root()
}

/// One epoch's CLOSE natively: `G' = sponge(G ‖ E ‖ W ‖ c'' ‖ span_aux(32e))`.
#[must_use]
pub fn epoch_step_of(g: &Lanes, e_root: &Lanes, w_root: &Lanes, c_pre: &Lanes, epoch: u64) -> Lanes {
    let words: Vec<Fa4> = g.iter().chain(e_root).chain(w_root).chain(c_pre).copied().chain(epoch_aux(epoch)).collect();
    sponge_words(&words)
}

/// One epoch step natively. `None` past a bound.
#[must_use]
pub fn step_g(g: &Lanes, ep: &EpochRec) -> Option<Lanes> {
    // ⭐ SC6c: the combined close (one shard: its own, in bucket form); ⭐ U1e-i: from the record's view when it carries one
    let (ie, w, cp) = ep.slot_closes()?.comb()?;
    Some(epoch_step_of(g, &ie, &w, &cp, ep.epoch))
}

/// The tree of an epoch with no tags: what an inactive slot is laid against (built once, ≈ 2^18 compressions).
fn empty_epoch_tree() -> &'static crate::epoch_imt::EpochImt {
    static T: std::sync::OnceLock<crate::epoch_imt::EpochImt> = std::sync::OnceLock::new();
    T.get_or_init(crate::epoch_imt::EpochImt::new)
}

/// The epoch leaf's values (absent: the statement-only build every verifier makes).
pub struct EpochLeafVals<'a> {
    pub entries: &'a [Entry],
    pub g_start: Lanes,
    pub f_start: &'a [bool],
    /// 1 ..= [`LEAF_EPOCHS`] consecutive epochs, oldest first.
    pub epochs: &'a [EpochRec],
    /// A dishonest prover's created bits (tamper pins only; `None` on every honest path).
    pub force_created: Option<&'a [bool]>,
}

fn blank_absence() -> crate::epoch_imt::AbsentWitness {
    crate::epoch_imt::blank_absent()
}

/// What the native pass hands the circuit.
struct Native {
    list: Lanes,
    gs: Lanes,
    ge: Lanes,
    fs: Vec<bool>,
    fe: Vec<bool>,
    created: Vec<bool>,
    /// per slot: active, the COMBINED (I, W, c'') the chain absorbs (⭐ SC6c: the bucket trees over the slot's shards), the epoch
    /// index its aux names
    act: Vec<bool>,
    e_roots: Vec<Lanes>,
    w_roots: Vec<Lanes>,
    c_pres: Vec<Lanes>,
    epoch: Vec<u64>,
    /// per entry, per slot: its absence against its TAG SHARD's tag tree root (⭐ SC6b: the indexed tree's low leaf)
    abs: Vec<Vec<crate::epoch_imt::AbsentWitness>>,
    /// ⭐ SC6c — per entry, per slot: that shard root and its bucket path at the entry's bucket β to the slot's combined I
    ib: Vec<Vec<(Lanes, Vec<Lanes>)>>,
    /// per entry: (slot, walk index, path) of its creation (slot 0, index 0, zeros when not created here)
    mem: Vec<(usize, u64, Vec<Lanes>)>,
    /// ⭐ SC6c — per entry: its creation shard's W, the bucket it walks from and its bucket path to the slot's combined W
    wa: Vec<(Lanes, u64, Vec<Lanes>)>,
}

/// Do the epochs follow one another, one to [`LEAF_EPOCHS`] of them, each holding a whole epoch of records?
#[must_use]
pub fn consecutive(epochs: &[EpochRec]) -> bool {
    !epochs.is_empty()
        && epochs.len() <= LEAF_EPOCHS
        && epochs.iter().enumerate().all(|(j, e)| e.epoch == epochs[0].epoch + j as u64 && (e.records.len() == EPOCH_FIXED_RECORDS || (e.records.is_empty() && e.w.is_some())))
}

/// The created bits a run of epochs sets: an entry not yet created whose leaf is among its records' outputs.
#[must_use]
pub fn created_in(entries: &[Entry], f_start: &[bool], epochs: &[EpochRec]) -> Vec<bool> {
    // ⭐ SC7: in any shard's records the epoch carries
    entries
        .iter()
        .zip(f_start)
        .map(|((_, leaf, _), &fs)| !fs && epochs.iter().any(|e| e.records_by_shard().iter().any(|(_, rs)| rs.iter().any(|r| r.contains(leaf)))))
        .collect()
}

/// Public work for a single complete epoch shared by lists in one carrier update.
/// The record and its derived tree cannot be edited separately. Nothing is saved
/// across a restart or rewind. Each entry still builds its own paths and statement.
pub struct PreparedEpoch {
    epoch: EpochRec,
    roots: crate::span_chain::RecordRoots,
    tree: crate::epoch_imt::EpochImt,
    w: Lanes,
    closes: SlotCloses,
}

impl PreparedEpoch {
    pub fn new(epoch: EpochRec) -> Option<Self> {
        if epoch.light.is_some() || epoch.w.is_some() || !consecutive(std::slice::from_ref(&epoch)) {
            return None;
        }
        let tree = epoch_tree(&epoch.tags)?;
        let roots = crate::span_chain::RecordRoots::new(&epoch.records)?;
        let w = roots.full_root()?;
        let closes = epoch.slot_closes()?;
        Some(Self { epoch, roots, tree, w, closes })
    }

    #[must_use]
    pub fn epoch(&self) -> &EpochRec {
        &self.epoch
    }
}

fn native(k: usize, v: &EpochLeafVals<'_>, prepared: Option<&PreparedEpoch>) -> Result<Native, String> {
    if let Some(batch) = prepared {
        if v.epochs.len() != 1 || !std::ptr::eq(batch.epoch(), &v.epochs[0]) {
            return Err("the prepared tree belongs to another epoch".into());
        }
    }
    if v.entries.len() != k || v.f_start.len() != k || !consecutive(v.epochs) {
        return Err("the epoch leaf's values are not its kind's (k entries over 1 ..= LEAF_EPOCHS consecutive whole epochs)".into());
    }
    let n = v.epochs.len();
    let last = v.epochs[n - 1].epoch;
    let empty = empty_epoch_tree();
    let mut act = Vec::with_capacity(LEAF_EPOCHS);
    let (mut e_roots, mut w_roots, mut epoch) = (Vec::with_capacity(LEAF_EPOCHS), Vec::with_capacity(LEAF_EPOCHS), Vec::with_capacity(LEAF_EPOCHS));
    let mut c_pres = Vec::with_capacity(LEAF_EPOCHS);
    let mut abs: Vec<Vec<crate::epoch_imt::AbsentWitness>> = vec![Vec::with_capacity(LEAF_EPOCHS); k];
    let mut ib: Vec<Vec<(Lanes, Vec<Lanes>)>> = vec![Vec::with_capacity(LEAF_EPOCHS); k];
    let mut slot_cl: Vec<SlotCloses> = Vec::with_capacity(LEAF_EPOCHS);
    let mut g = v.g_start;
    for j in 0..LEAF_EPOCHS {
        let shared = prepared.filter(|_| j == 0);
        let (tree_owned, w_root, c_pre, e) = if let Some(batch) = shared {
            (None, batch.w, batch.epoch.c_pre, batch.epoch.epoch)
        } else if j < n {
            let ep = &v.epochs[j];
            // a light epoch builds no tree: its root and pairs are the keeper's
            let t = if ep.light.is_some() { None } else { Some(epoch_tree(&ep.tags).ok_or("an epoch's tags do not make its tag tree (a repeat or past its bound)")?) };
            (t, ep.w_root().ok_or("a record holds more leaves than its shape")?, ep.c_pre, ep.epoch)
        } else {
            // an inactive slot: a real epoch index past the last, the empty tree, domain W and c''; the chain does not absorb it
            let dom = |d: u32| sponge_words(&[Fa4::from_u32(d), Fa4::from_u32(j as u32)]);
            (None, dom(0x5749_4E30), dom(0x4350_5230), last + 1 + (j - n) as u64)
        };
        let light = (j < n).then(|| v.epochs[j].light.as_ref()).flatten();
        let tree = shared.map(|batch| &batch.tree).or(tree_owned.as_ref()).unwrap_or(empty);
        let root = light.map_or_else(|| tree.root(), |l| l.e_root);
        // ⭐ SC6c: the slot's shards' closes (an inactive slot: its own domain values, one shard), and their combined values;
        // ⭐ U1e-i: or the record's constant-size view (`SlotCloses`: the leaf reads only the shards it names)
        let closes = if let Some(batch) = shared {
            batch.closes.clone()
        } else if j < n {
            v.epochs[j].slot_closes().ok_or("an epoch's shards do not hold its own tag root at its tags' shard")?
        } else {
            SlotCloses::Full(vec![(root, w_root, c_pre)])
        };
        let (comb_i, comb_w, comb_c) = closes.comb().ok_or("a slot's shard count is not a power of two")?;
        if j < n {
            g = epoch_step_of(&g, &comb_i, &comb_w, &comb_c, e);
        }
        let k_sh = closes.k();
        // ⭐ SC7: each entry reads its OWN tag shard's tree (the record's own, or one of `more`'s), whose root walks at its bucket
        let own_shard = if j < n { v.epochs[j].tags_shard } else { 0 };
        let mut others: std::collections::HashMap<u64, crate::epoch_imt::EpochImt> = std::collections::HashMap::new();
        // an entry whose epoch tag the epoch carries has no honest step: it is laid blank and the proof fails closed
        for (i, (nf, _, beta)) in v.entries.iter().enumerate() {
            let b_u = u64::from(p3_field::PrimeField32::as_canonical_u32(beta));
            let s_i = shard_of_bucket(b_u, k_sh);
            let (_, path) = closes.i_path(s_i, b_u as usize).ok_or("an entry's bucket past the tree, or its shard not in the slot's view")?;
            // ⭐ B4 layer 7: the key is the note's tag IN ITS BUCKET, the form its gate publishes; a light epoch's absence is
            // the keeper's pair it lies between
            let key = crate::absence_ssa::bucketed_lanes(&crate::epoch_tag::tag_lanes(nf, e), *beta);
            let (r_i, a) = if s_i == own_shard {
                (root, match light {
                    Some(l) => crate::epoch_imt::absent_from_run(&l.run, &key),
                    None => tree.absent(&key),
                })
            } else if let Some(tags) = (j < n).then(|| v.epochs[j].tags_of(s_i)).flatten() {
                if !others.contains_key(&s_i) {
                    others.insert(s_i, epoch_tree(tags).ok_or("another shard's tags do not make its tag tree")?);
                }
                let t = &others[&s_i];
                (t.root(), t.absent(&key))
            } else {
                (root, None) // the shard's tags are not held: no honest step, the leaf fails closed
            };
            // WALLET-EPOCH-LEAF diagnosis (lane speed5-b4, 2026-11-26): which native case laid a blank absence (fixed strings: the
            // case and the slot index only, no tag, key or value), so the circuit's "absent from slot j's tag tree" refusal is read
            if a.is_none() {
                let why = if s_i != own_shard {
                    "its tag shard is not the record's and that shard's tags are not held"
                } else if light.is_some() {
                    "the light epoch's run does not bracket its key"
                } else if key == crate::sorted_span::low_sentinel() {
                    "its key IS the low sentinel (all lanes zero: the tag was never computed)"
                } else if key[1..] == [Fa4::ZERO; RATE - 1] {
                    "its key's lanes 1..7 are zero (only the bucket lane is set: the tag was never computed)"
                } else if tree.member(&key).is_some() {
                    "its key IS in the slot's tag tree (the tag is present)"
                } else if crate::epoch_imt::ord(&key) >= crate::epoch_imt::ord(&crate::sorted_span::high_sentinel()) {
                    "its key is at or past the high sentinel"
                } else {
                    "no value of the tree lies below its key"
                };
                eprintln!("[epoch-leaf] ⛔ entry {i} at slot {j}: no absence witness: {why} (shards {k_sh})");
            }
            ib[i].push((r_i, path));
            abs[i].push(a.unwrap_or_else(blank_absence));
        }
        act.push(j < n);
        slot_cl.push(closes);
        e_roots.push(comb_i);
        w_roots.push(comb_w);
        c_pres.push(comb_c);
        epoch.push(e);
    }
    let mut created = v.force_created.map_or_else(|| created_in(v.entries, v.f_start, v.epochs), <[bool]>::to_vec);
    // ⭐ B4 layer 7: a light epoch's creation walk makes a bucket keeper's one entry (its records are not held)
    let light_walk = v.epochs.iter().enumerate().find_map(|(j, ep)| ep.light.as_ref().and_then(|l| l.walk.clone()).map(|w| (j, w)));
    if let (Some(_), Some(c0)) = (light_walk.as_ref(), created.first_mut()) {
        if k == 1 && !v.f_start[0] && v.force_created.is_none() {
            *c0 = true;
        }
    }
    let fe: Vec<bool> = v.f_start.iter().zip(&created).map(|(a, b)| *a || *b).collect();
    let mut mem = Vec::with_capacity(k);
    let mut made_shard: Vec<Option<u64>> = Vec::with_capacity(k);
    for (i, (_, leaf, _)) in v.entries.iter().enumerate() {
        if let (true, Some((j, (ix, path)))) = (i == 0 && k == 1 && created[0] && v.epochs.iter().all(|ep| ep.records.is_empty()), light_walk.as_ref()) {
            mem.push((*j, *ix, path.clone()));
            made_shard.push(Some(v.epochs[*j].records_shard)); // a keeper's walk is from its records' shard
            continue;
        }
        // ⭐ SC7: the leaf in any shard's records of the epoch; its shard is the creation's
        let at = if created[i] {
            v.epochs.iter().enumerate().find_map(|(j, ep)| {
                ep.records_by_shard().into_iter().find_map(|(sh, rs)| {
                    rs.iter().enumerate().find_map(|(r, rec)| rec.iter().position(|l| l == leaf).map(|p| (j, sh, r, p))).map(|x| (x, rs))
                })
            })
        } else {
            None
        };
        mem.push(match &at {
            Some(((j, _, r, p), rs)) => {
                // Reuse only the exact slice owned by this prepared epoch.
                // Extra shards and unprepared callers derive their own roots.
                let walk = match prepared.filter(|b| std::ptr::eq(*rs, b.epoch.records.as_slice())) {
                    Some(batch) => batch.roots.path(&rs[*r], *r, *p),
                    None => tail_path(rs, *r, *p),
                };
                let (ix, path) = walk.ok_or("a leaf position past the record")?;
                (*j, ix, path)
            }
            None => (0, 0, vec![[Fa4::ZERO; RATE]; TAIL_DEPTH]),
        });
        made_shard.push(at.map(|((_, sh, _, _), _)| sh));
    }
    // ⭐ SC6c: each created entry's W is its creation shard's, walked at a bucket of that shard into the slot's combined W
    let mut wa = Vec::with_capacity(k);
    for i in 0..k {
        let (slot, _, _) = mem[i];
        let cl = &slot_cl[slot];
        let a = if created[i] && slot < n { made_shard[i].unwrap_or(v.epochs[slot].records_shard) as usize } else { cl.any_shard() as usize };
        let runs = BUCKET_DEPTH - cl.k().trailing_zeros() as usize;
        let bucket = (a << runs) as u64;
        // ⭐ U1e-i: the creation shard's W and its path, from every close or from the slot's view (which names that shard)
        let (w_a, path) = cl.w_path(a as u64, bucket as usize).ok_or("a creation shard past the slot's shards, or not in its view")?;
        // ⛔ WALLET-EPOCH-LEAF (lane speed5-b4, 2026-11-26) — AN UNCREATED ENTRY'S W_A IS ZERO IN THE WITNESS. The circuit checks
        // `c · walk − W_A = 0` per lane ("an uncreated entry's selector is all zero and its walk is multiplied away"): with c = 0 it
        // states W_A = 0, and this witness laid the slot's any-shard W there, non-zero, so EVERY epoch in which a held note is not
        // newly created refused the leaf — a pending note before its making record, and every epoch after its own (F_start set).
        // MEASURED (one-node rig, 6e3a4f5f): "[prove-node] … [epoch leaf: entry 0: its leaf walks to its shard's W_A (lane 0)]" on
        // every pass, the native creation check (which skips uncreated entries) silent. The circuit is unchanged: the second check,
        // `c · cw − sel = 0`, holds with sel = 0 (no slot selected), and the bucket walk (`cix`) still runs on the kept bucket and path.
        let w_a = if created[i] { w_a } else { [Fa4::ZERO; RATE] };
        wa.push((w_a, bucket, path));
    }
    // ⛔ WALLET-EPOCH-LEAF (lane speed5-b4, 2026-11-26) — THE CREATION WALK, CHECKED NATIVELY BEFORE ANY TRACE IS LAID. MEASURED (one-node
    // rig, 8b9fd89e): "[prove-node] … phase [epoch leaf: entry 0: its leaf walks to its shard's W_A (lane 0)]" — the circuit refused it
    // deep in the trace, naming no side. Here the same walk (`span_chain::walk_root`, the circuit's own, natively) is compared with the
    // shard's W_A, and a mismatch refuses with WHICH inputs disagree: the shard, its record count in the epoch and the slot (counts only;
    // no leaf, position, bucket or value). The circuit still checks it; this only says why it would fail.
    for (i, (_, leaf, _)) in v.entries.iter().enumerate() {
        if !created[i] {
            continue;
        }
        let (slot, ix, path) = &mem[i];
        let reached = crate::span_chain::walk_root(leaf, *ix, path);
        if reached != wa[i].0 {
            let sh = made_shard[i];
            let recs = sh.and_then(|s| v.epochs.get(*slot).and_then(|ep| ep.records_by_shard().into_iter().find(|(x, _)| *x == s).map(|(_, rs)| rs.len())));
            return Err(format!(
                "entry {i}'s creation walk over its shard's served records does not reach the W the epoch close names for that shard \
                 (slot {slot}, shard {sh:?}, {recs:?} record(s) of the shard in the epoch, {} epoch(s), the close {})",
                v.epochs.len(),
                if matches!(slot_cl[*slot], SlotCloses::Full(_)) { "in full" } else { "by view" }
            ));
        }
    }
    Ok(Native { list: nfs_digest(v.entries), gs: v.g_start, ge: g, fs: v.f_start.to_vec(), fe, created, act, e_roots, w_roots, c_pres, epoch, abs, ib, mem, wa })
}

fn blank(k: usize) -> Native {
    let z = [Fa4::ZERO; RATE];
    Native {
        list: z,
        gs: z,
        ge: z,
        fs: vec![false; k],
        fe: vec![false; k],
        created: vec![false; k],
        act: vec![false; LEAF_EPOCHS],
        e_roots: vec![z; LEAF_EPOCHS],
        w_roots: vec![z; LEAF_EPOCHS],
        c_pres: vec![z; LEAF_EPOCHS],
        epoch: vec![0; LEAF_EPOCHS],
        abs: (0..k).map(|_| (0..LEAF_EPOCHS).map(|_| blank_absence()).collect()).collect(),
        ib: (0..k).map(|_| (0..LEAF_EPOCHS).map(|_| (z, vec![z; BUCKET_DEPTH])).collect()).collect(),
        mem: (0..k).map(|_| (0, 0, vec![z; TAIL_DEPTH])).collect(),
        wa: (0..k).map(|_| (z, 0, vec![z; BUCKET_DEPTH])).collect(),
    }
}

fn arr(v: &[Addr]) -> [Addr; RATE] {
    v[..RATE].try_into().expect("eight lanes")
}

/// Assert a span aux's role lanes (END 1, role 2, lanes 5 and 6 zero); its index lanes are bound by the chain's end.
fn assert_span_role(b: &mut Builder, xa: &[Addr]) {
    b.assert_eq(base(xa[3]), Ext::ONE);
    let r = b.sub(base(xa[4]), Ext::ONE);
    let r = b.sub(r, Ext::ONE);
    b.assert_eq(r, Ext::ZERO);
    b.assert_eq(base(xa[5]), Ext::ZERO);
    b.assert_eq(base(xa[6]), Ext::ZERO);
}

/// ⭐ B4b — THE EPOCH LEAF's program over `k` entries and [`LEAF_EPOCHS`] slots; returns the builder and the statement
/// `(list digest, G_start, G_end, F_end)`.
#[allow(clippy::type_complexity)]
pub fn epoch_leaf_builder(k: usize, vals: Option<&EpochLeafVals<'_>>) -> Result<(Builder, Lanes, Lanes, Lanes, Vec<bool>), String> {
    leaf_for_lists(k, vals, None)
}

#[allow(clippy::type_complexity)]
pub(crate) fn leaf_for_lists(k: usize, vals: Option<&EpochLeafVals<'_>>, prepared: Option<&PreparedEpoch>) -> Result<(Builder, Lanes, Lanes, Lanes, Vec<bool>), String> {
    if k == 0 {
        return Err("an epoch leaf states at least one entry".into());
    }
    let n = match vals {
        Some(v) => native(k, v, prepared)?,
        None => blank(k),
    };
    let b = epoch_program(&n, vals.map(|v| v.entries));
    Ok((b, n.list, n.gs, n.ge, n.fe))
}

/// Emit the same constraints for both the statement layout and the checked native values.
/// A call retains no data. The public builder always checks supplied values before emission.
fn epoch_program(n: &Native, entries: Option<&[Entry]>) -> Builder {
    let k = n.fs.len();
    let mut b = Builder::new();
    let zero = [Fa4::ZERO; RATE];
    let io_v = if entries.is_some() { abs_io(&n.list, &n.gs, &n.ge, &n.fs, &n.fe) } else { zero };
    let io = b.public_vals(&io_v);
    // the entries and their digest
    let e_words: Vec<Fa4> = match entries {
        Some(es) => es.iter().flat_map(crate::absence_ssa::entry_words).collect(),
        None => vec![Fa4::ZERO; k * crate::absence_ssa::ENTRY_W],
    };
    let ea = b.load(&e_words);
    let list_d = sponge_addrs(&mut b, &ea);
    b.phase = "epoch leaf: the entry bits".to_string(); // WALLET-EPOCH-LEAF: a refusal names its stage
    // the bits: F_start boolean, created boolean and never on an already-created entry, F_end = F_start + created
    let fsa = b.load(&n.fs.iter().map(|&x| bit(x)).collect::<Vec<_>>());
    let cra = b.load(&n.created.iter().map(|&x| bit(x)).collect::<Vec<_>>());
    let mut fe: Vec<Ext> = Vec::with_capacity(k);
    for j in 0..k {
        let (s, c) = (base(fsa[j]), base(cra[j]));
        for x in [s, c] {
            let nx = b.sub(Ext::ZERO, x);
            b.assert_mul_add_zero(x, x, nx); // x² − x = 0
        }
        b.assert_mul_add_zero(s, c, Ext::ZERO); // created only once
        fe.push(b.add(s, c));
    }
    b.phase = "epoch leaf: the slots".to_string();
    // the slots: active bits (the first set, a prefix), each slot's tag tree root (I_end, SC6b), W and aux; the chain absorbs an
    // active slot only
    let imt_k = crate::epoch_imt::imt_consts(&mut b);
    let gs = b.load(&n.gs);
    let mut g: [Addr; RATE] = arr(&gs);
    let acta = b.load(&n.act.iter().map(|&x| bit(x)).collect::<Vec<_>>());
    let mut w_addrs: Vec<[Addr; RATE]> = Vec::with_capacity(LEAF_EPOCHS);
    for j in 0..LEAF_EPOCHS {
        let a = base(acta[j]);
        let na = b.sub(Ext::ZERO, a);
        b.assert_mul_add_zero(a, a, na); // a² − a = 0
        if j == 0 {
            b.assert_eq(a, Ext::ONE); // a leaf covers at least one epoch
        } else {
            let prev_off = b.sub(Ext::ONE, base(acta[j - 1]));
            b.assert_mul_add_zero(a, prev_off, Ext::ZERO); // active only after an active slot
        }
        let ea_root = arr(&b.load(&n.e_roots[j]));
        let wa = arr(&b.load(&n.w_roots[j]));
        let pa_c = b.load(&n.c_pres[j]); // c'': a witness, bound by the close's own hash
        let ya = b.load(&epoch_aux(n.epoch[j]));
        assert_span_role(&mut b, &ya);
        let words: Vec<Addr> = g.iter().chain(&ea_root).chain(&wa).chain(&pa_c).chain(&ya).copied().collect();
        let s = sponge_addrs(&mut b, &words);
        for l in 0..RATE {
            let d = b.sub(base(s[l]), base(g[l]));
            g[l] = b.mul_add(a, d, base(g[l])).0[0]; // g' = g + a·(step − g)
        }
        // every entry's epoch tag (from THIS slot's chain-bound aux, which also asserts the aux opens an epoch) absent
        // from the slot's sorted root
        for i in 0..k {
            b.phase = format!("epoch leaf: entry {i} absent from slot {j}'s tag tree");
            let nf = arr(&ea[i * crate::absence_ssa::ENTRY_W..i * crate::absence_ssa::ENTRY_W + RATE]);
            let mut key = crate::epoch_tag::emit_tag(&mut b, nf, ya[0], ya[1], ya[2]);
            key[0] = crate::absence_ssa::emit_bucket_lane(&mut b, ea[i * crate::absence_ssa::ENTRY_W + 2 * RATE]); // ⭐ B4 layer 7
            // ⭐ SC6b/SC6c: absent from its TAG SHARD's tag tree, whose root sits at the entry's bucket β of the slot's combined root
            let ib_a = arr(&b.load(&n.ib[i][j].0));
            crate::epoch_imt::emit_absent(&mut b, imt_k, ib_a, &key, &n.abs[i][j]);
            let (mut cur, mut ix) = (ib_a, ea[i * crate::absence_ssa::ENTRY_W + 2 * RATE]);
            for lvl in 0..BUCKET_DEPTH {
                let sib = arr(&b.load(&n.ib[i][j].1[lvl]));
                let (nx, i2, _) = b.comp(cur, sib, ix, crate::ssa::ONE, Fa4::ONE, None);
                cur = nx;
                ix = i2;
            }
            b.assert_eq(base(ix), Ext::ZERO); // ⭐ U1: β < 2^24, a real key word
            for l in 0..RATE {
                b.assert_eq(base(cur[l]), base(ea_root[l])); // the shard root IS the slot's combined root at β
            }
        }
        w_addrs.push(wa);
    }
    b.phase = "epoch leaf: creation".to_string();
    // CREATION: a created entry's leaf walks TAIL_DEPTH levels to the W of the one ACTIVE slot a one-hot selector names; an
    // uncreated entry's selector is all zero and its walk is multiplied away
    for i in 0..k {
        b.phase = format!("epoch leaf: entry {i}'s creation walk");
        let c = base(cra[i]);
        let (slot_v, ix_v) = (n.mem[i].0, n.mem[i].1);
        let ha = b.load(&(0..LEAF_EPOCHS).map(|j| bit(n.created[i] && j == slot_v)).collect::<Vec<_>>());
        let mut sum = Ext::ZERO;
        let mut sel = [Ext::ZERO; RATE];
        for j in 0..LEAF_EPOCHS {
            let h = base(ha[j]);
            let nh = b.sub(Ext::ZERO, h);
            b.assert_mul_add_zero(h, h, nh); // h² − h = 0
            let off = b.sub(Ext::ONE, base(acta[j]));
            b.phase = format!("epoch leaf: entry {i}: made in an absorbed epoch (slot {j})");
            b.assert_mul_add_zero(h, off, Ext::ZERO); // only an absorbed epoch makes a note
            sum = b.add(sum, h);
            for l in 0..RATE {
                sel[l] = b.mul_add(h, base(w_addrs[j][l]), sel[l]);
            }
        }
        b.assert_eq(sum, c); // one slot when created, none when not
        let leaf = arr(&ea[i * crate::absence_ssa::ENTRY_W + RATE..i * crate::absence_ssa::ENTRY_W + 2 * RATE]);
        let pa = b.load(&[Fa4::from_u64(ix_v)])[0];
        let (mut walk, mut ix) = (leaf, pa);
        for lvl in 0..TAIL_DEPTH {
            let sib = arr(&b.load(&n.mem[i].2[lvl]));
            let (nx, i2, _) = b.comp(walk, sib, ix, crate::ssa::ONE, Fa4::ONE, None);
            walk = nx;
            ix = i2;
        }
        b.phase = format!("epoch leaf: entry {i}: its walk index fits TAIL_DEPTH");
        b.assert_eq(base(ix), Ext::ZERO); // a walk index below 2^TAIL_DEPTH: a real record and position
        // ⭐ SC6c: the walk reaches its creation shard's W_A, and W_A sits at a bucket of that shard in the slot's combined W
        let wa_a = arr(&b.load(&n.wa[i].0));
        let bix = b.load(&[Fa4::from_u64(n.wa[i].1)])[0];
        let (mut cw, mut cix) = (wa_a, bix);
        for lvl in 0..BUCKET_DEPTH {
            let sib = arr(&b.load(&n.wa[i].2[lvl]));
            let (nx, i2, _) = b.comp(cw, sib, cix, crate::ssa::ONE, Fa4::ONE, None);
            cw = nx;
            cix = i2;
        }
        b.phase = format!("epoch leaf: entry {i}: a real bucket");
        b.assert_eq(base(cix), Ext::ZERO); // a real bucket
        for l in 0..RATE {
            let nw = b.sub(Ext::ZERO, base(wa_a[l]));
            b.phase = format!("epoch leaf: entry {i}: its leaf walks to its shard's W_A (lane {l})");
            b.assert_mul_add_zero(c, base(walk[l]), nw); // created ⇒ the walk's root is its shard's W_A
            let ns = b.sub(Ext::ZERO, sel[l]);
            b.phase = format!("epoch leaf: entry {i}: W_A walks to the epoch's combined W (lane {l})");
            b.assert_mul_add_zero(c, base(cw[l]), ns); // created ⇒ W_A walks to that epoch's combined W
        }
    }
    b.phase = "epoch leaf: the io binding".to_string();
    // io = sponge(list ‖ G_start ‖ G_end ‖ F_start ‖ F_end)
    let words: Vec<Addr> =
        list_d.iter().copied().chain(gs.iter().copied()).chain(g.iter().copied()).chain(fsa.iter().copied()).chain(fe.iter().map(|e| e.0[0])).collect();
    let d = sponge_addrs(&mut b, &words);
    for l in 0..RATE {
        b.assert_eq(base(d[l]), base(io[l]));
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    // The native precheck rejects before a trace exists. Independently exercise the same
    // statement's creation constraint with a test fixture, and require its precise phase.
    fn check_creation_refusal(input: &EpochLeafVals<'_>, fixture: &Native) {
        assert!(matches!(epoch_leaf_builder(1, Some(input)), Err(why)
            if why.starts_with("entry 0's creation walk over its shard's served records does not reach the W")));
        let b = epoch_program(fixture, Some(input.entries));
        assert!(b.mismatch.as_deref().is_some_and(|s| s.starts_with("[epoch leaf: entry 0: its leaf walks to its shard's W_A (lane ")),
            "the circuit must also reject at the creation root comparison");
    }

    fn lanes(seed: u64) -> Lanes {
        core::array::from_fn(|i| Fa4::from_u64((seed * 8 + i as u64 + 1) % 0x7F00_0000))
    }

    fn epoch(e: u64, made: Option<Lanes>, spent: Option<Lanes>) -> EpochRec {
        let mut records: Vec<Vec<Lanes>> = (0..EPOCH_FIXED_RECORDS as u64).map(|r| vec![lanes(1_000_000 + e * 10_000 + r)]).collect();
        if let Some(l) = made {
            records[5].push(l);
        }
        let mut tags: Vec<Lanes> = (0..64).map(|t| lanes(9_000_000 + e * 1_000 + t)).collect();
        if let Some(t) = spent {
            tags.push(t);
        }
        EpochRec { epoch: e, tags, records, c_pre: lanes(5_000_000 + e), w: None, light: None, shards: Vec::new(), tags_shard: 0, records_shard: 0, more: Vec::new(), view: None }
    }

    #[test]
    fn shared_epoch_preserves_each_lists_inputs_and_rejects_a_different_epoch() {
        let leaf = lanes(78);
        let batch = PreparedEpoch::new(epoch(3, Some(leaf), None)).expect("complete epoch");
        let eps = std::slice::from_ref(batch.epoch());
        let rs = &batch.epoch().records;
        for r in [0, 5, EPOCH_FIXED_RECORDS - 1] {
            let slot = rs[r].len() - 1;
            let walk = batch.roots.path(&rs[r], r, slot).expect("record path");
            assert_eq!(tail_path(rs, r, slot), Some(walk.clone()));
            assert_eq!(crate::span_chain::walk_root(&rs[r][slot], walk.0, &walk.1), batch.w);
            assert!(batch.roots.path(&[lanes(998)], r, slot).is_none());
        }
        for (i, note, prior) in [(0, leaf, false), (1, lanes(79), true), (2, lanes(80), false)] {
            let entries = [(lanes(93 + i), note, Fa4::from_u64(11 + i))];
            let v = EpochLeafVals { entries: &entries, g_start: lanes(41), f_start: &[prior], epochs: eps, force_created: None };
            let plain = native(1, &v, None).expect("single list");
            let shared = native(1, &v, Some(&batch)).expect("shared public epoch");
            assert_eq!((shared.list, shared.gs, shared.ge, shared.fs, shared.fe, shared.created),
                       (plain.list, plain.gs, plain.ge, plain.fs, plain.fe, plain.created));
            assert_eq!((shared.act, shared.e_roots, shared.w_roots, shared.c_pres, shared.epoch),
                       (plain.act, plain.e_roots, plain.w_roots, plain.c_pres, plain.epoch));
            assert_eq!((shared.abs, shared.ib, shared.mem, shared.wa), (plain.abs, plain.ib, plain.mem, plain.wa));
            let changed = epoch(3, Some(lanes(88)), None);
            let other = EpochLeafVals { epochs: std::slice::from_ref(&changed), ..v };
            assert!(native(1, &other, Some(&batch)).is_err());
        }
        let mut partial = epoch(3, None, None);
        partial.records.pop();
        assert!(PreparedEpoch::new(partial).is_none());
        let mut held_root = epoch(3, None, None);
        held_root.w = Some(lanes(44));
        assert!(PreparedEpoch::new(held_root).is_none());
        let mut duplicate = epoch(3, None, None);
        duplicate.tags.push(duplicate.tags[0]);
        assert!(PreparedEpoch::new(duplicate).is_none());
    }


    /// ⭐ SOLSTICE SC6c (a′) PIN — A NOTE MADE ON SHARD 0 AND SPENT ON SHARD 1 of a two-shard chain: its leaf steps the COMBINED
    /// chain (the native `step_g`'s end), proves its absence against shard 1's tag tree root walked at its bucket into the combined
    /// root, and its creation by shard 0's W walked into the combined W. LIES refused: a record naming the wrong tag shard (no
    /// leaf), an entry whose bucket is not its tag shard's (the bucket walk misses), a creation walked into the other shard's W.
    #[test]
    fn sc6c_a_note_made_on_one_shard_and_spent_on_another_proves_on_the_combined_chain() {
        let (nf, leaf) = (lanes(77), lanes(78));
        let beta1 = Fa4::from_u64((4096 + 7) << usdm_decider::whir_rec_block::BUCKET_SHIFT | 5); // ⭐ U1: a key word in bucket 4103 (shard 1 of 2 owns buckets 4096 .. 8191)
        let shard_rec = |e: u64, salt: u64, made: Option<Lanes>| {
            let mut ep = epoch(e + salt, made, None);
            ep.epoch = e;
            ep
        };
        let two = |e: u64, made: bool, tags_shard: u64, records_shard: u64| -> EpochRec {
            let s0 = shard_rec(e, 0, made.then_some(leaf));
            let s1 = shard_rec(e, 500, None);
            let close = |x: &EpochRec| (x.tag_root().expect("a tag tree"), x.w_root().expect("a W"), x.c_pre);
            EpochRec {
                epoch: e,
                tags: s1.tags.clone(),
                records: if records_shard == 0 { s0.records.clone() } else { s1.records.clone() },
                c_pre: s1.c_pre,
                w: None,
                light: None,
                shards: vec![close(&s0), close(&s1)],
                tags_shard,
                records_shard,
                more: Vec::new(),
                view: None,
            }
        };
        let eps: Vec<EpochRec> = (3..3 + LEAF_EPOCHS as u64).map(|e| two(e, e == 3, 1, 0)).collect();
        let g0 = lanes(4_000_000);
        let ge = eps.iter().try_fold(g0, |g, e| step_g(&g, e)).expect("the combined epochs step");
        let v = EpochLeafVals { entries: &[(nf, leaf, beta1)], g_start: g0, f_start: &[false], epochs: &eps, force_created: None };
        let (b, _, _, end, fe) = epoch_leaf_builder(1, Some(&v)).expect("CALIBRATION: the leaf builds");
        assert!(b.mismatch.is_none(), "⛔ the honest cross-shard leaf failed: {:?}", b.mismatch);
        assert_eq!((end, fe), (ge, vec![true]), "⛔ the leaf's end is not the combined chain's, or the note is not made");
        let (_, prog) = crate::ssa::lay(&b).expect("lays");
        assert!(prog.nvars <= 15, "⛔ the epoch leaf lays {} rows (2^{}), past the family's 2^15", prog.rows, prog.nvars);
        // ⭐⭐ U1e-i: the SAME epochs carrying a constant-size view of the combined close (the two shards they read) in place of every
        // close step the same combined chain and build the same leaf; a view with a forged sibling, or one that does not name the
        // record's own tags' shard, builds none
        let viewed: Vec<EpochRec> = eps
            .iter()
            .map(|e| EpochRec { shards: Vec::new(), view: crate::span_chain::ShardView::of(&e.shards, &[e.tags_shard, e.records_shard]), ..e.clone() })
            .collect();
        assert!(viewed.iter().all(|e| e.view.as_ref().is_some_and(|v| v.holds() && v.sides.len() == 2)), "⛔ U1e-i: the view does not hold");
        assert_eq!(viewed.iter().try_fold(g0, |g, e| step_g(&g, e)), Some(ge), "⛔ U1e-i: the view's combined chain is not the closes'");
        let vv = EpochLeafVals { entries: &[(nf, leaf, beta1)], g_start: g0, f_start: &[false], epochs: &viewed, force_created: None };
        let (bv, _, _, endv, fev) = epoch_leaf_builder(1, Some(&vv)).expect("U1e-i: the leaf builds from the view");
        assert!(bv.mismatch.is_none(), "⛔ U1e-i: the honest leaf over views failed: {:?}", bv.mismatch);
        assert_eq!((endv, fev), (ge, vec![true]), "⛔ U1e-i: the view's leaf end differs from the closes'");
        let mut forged = viewed.clone();
        if let Some(v) = forged[1].view.as_mut() {
            v.sides[0].i_sib[0] = lanes(9_999_999);
        }
        let vf = EpochLeafVals { entries: &[(nf, leaf, beta1)], g_start: g0, f_start: &[false], epochs: &forged, force_created: None };
        assert!(epoch_leaf_builder(1, Some(&vf)).is_err(), "⛔ U1e-i LIE: a view with a forged sibling built a leaf");
        let mut unnamed = viewed.clone();
        unnamed[0].view = crate::span_chain::ShardView::of(&eps[0].shards, &[0]);
        let vu = EpochLeafVals { entries: &[(nf, leaf, beta1)], g_start: g0, f_start: &[false], epochs: &unnamed, force_created: None };
        assert!(epoch_leaf_builder(1, Some(&vu)).is_err(), "⛔ U1e-i LIE: a view not naming the record's own tags' shard built a leaf");
        // a record naming the wrong tag shard: its own tag root is not the shards' at that index
        let wrong: Vec<EpochRec> = eps.iter().map(|e| EpochRec { tags_shard: 0, ..e.clone() }).collect();
        let vw = EpochLeafVals { entries: &[(nf, leaf, beta1)], g_start: g0, f_start: &[false], epochs: &wrong, force_created: None };
        assert!(epoch_leaf_builder(1, Some(&vw)).is_err(), "⛔ LIE: a record naming another tag shard built a leaf");
        // an entry whose bucket is shard 0's, absent from shard 1's tree: the bucket walk from shard 1's root misses
        let v0 = EpochLeafVals { entries: &[(nf, leaf, Fa4::from_u64(7))], g_start: g0, f_start: &[false], epochs: &eps, force_created: None };
        let (b0, ..) = epoch_leaf_builder(1, Some(&v0)).expect("builds");
        assert!(b0.mismatch.is_some(), "⛔ LIE: an entry proved absent on a shard its bucket is not");
        // a creation walked into the other shard's W
        let mut other = eps.clone();
        other[0] = EpochRec { records_shard: 1, ..eps[0].clone() };
        let vo = EpochLeafVals { entries: &[(nf, leaf, beta1)], g_start: g0, f_start: &[false], epochs: &other, force_created: Some(&[true]) };
        let mut moved = native(1, &v, None).expect("original shard");
        let bucket = 1usize << (BUCKET_DEPTH - 1);
        let (w, path) = eps[0].slot_closes().expect("two closes").w_path(1, bucket).expect("second shard");
        moved.wa[0] = (w, bucket as u64, path);
        check_creation_refusal(&vo, &moved);
    }

    /// ⭐ B4b PIN — THE EPOCH LEAF: a note made in epoch 3 and held through epoch 6 (LEAF_EPOCHS) proves in ONE leaf whose end
    /// is the native chain's and whose rows fit the family's 2^15; the statement-only program lays the same rows; a note whose
    /// tag an epoch carries does not prove; a leaf that names a creation no record holds does not prove.
    #[test]
    fn b4b_a_four_epochs_in_one_leaf() {
        let (nf, leaf) = (lanes(77), lanes(78));
        let mut eps: Vec<EpochRec> = (3..3 + LEAF_EPOCHS as u64).map(|e| epoch(e, None, None)).collect();
        eps[0] = epoch(3, Some(leaf), None);
        let g0 = lanes(4_000_000);
        let ge = eps.iter().try_fold(g0, |g, e| step_g(&g, e)).expect("the epochs step");
        let v = EpochLeafVals { entries: &[(nf, leaf, Fa4::ZERO)], g_start: g0, f_start: &[false], epochs: &eps, force_created: None };
        let t0 = std::time::Instant::now();
        let (b, _, _, end, fe) = epoch_leaf_builder(1, Some(&v)).expect("the leaf builds");
        assert!(b.mismatch.is_none(), "⛔ an assertion fails on an honest leaf: {:?}", b.mismatch);
        assert_eq!(end, ge, "⛔ the leaf's end is not the native chain's");
        assert_eq!(fe, vec![true], "the note is made in the leaf");
        let (_, prog) = crate::ssa::lay(&b).expect("lays");
        let (vb, ..) = epoch_leaf_builder(1, None).expect("the statement-only program builds");
        let (_, vprog) = crate::ssa::lay(&vb).expect("lays");
        println!("[b4b] epoch leaf, {} epochs: {} rows (2^{}), built in {:?}", eps.len(), prog.rows, prog.nvars, t0.elapsed());
        assert_eq!((prog.rows, prog.nvars), (vprog.rows, vprog.nvars), "⛔ the statement-only program lays other rows");
        assert!(prog.nvars <= 15, "⛔ the epoch leaf lays {} rows (2^{}), past the family's 2^15: every wrapper over it grows", prog.rows, prog.nvars);
        // spent in epoch 10: no honest absence step
        let mut spent = eps.clone();
        spent[2] = epoch(5, None, Some(crate::absence_ssa::tag_lanes_b0(&nf, 5)));
        let vs = EpochLeafVals { entries: &[(nf, leaf, Fa4::ZERO)], g_start: g0, f_start: &[false], epochs: &spent, force_created: None };
        let (bs, ..) = epoch_leaf_builder(1, Some(&vs)).expect("builds");
        assert!(bs.mismatch.is_some(), "⛔ LIE PASSED: a note whose epoch tag epoch 5 carries was proven absent");
        // a creation no record holds
        let none: Vec<EpochRec> = (3..3 + LEAF_EPOCHS as u64).map(|e| epoch(e, None, None)).collect();
        let vf = EpochLeafVals { entries: &[(nf, leaf, Fa4::ZERO)], g_start: g0, f_start: &[false], epochs: &none, force_created: Some(&[true]) };
        let mut missing = native(1, &EpochLeafVals { force_created: None, ..vf }, None).expect("uncreated note");
        missing.created[0] = true;
        missing.fe[0] = true;
        missing.wa[0].0 = none[0].w_root().expect("first epoch root");
        check_creation_refusal(&vf, &missing);
    }

    /// ⭐ B4 layer 7 PIN — A NOTE RECEIVED WHILE AWAY: its bucket keeper's LIGHT epochs (the sorted root, the pairs spanning
    /// bucket β, the creation walk) prove the same leaf, to the same end, as the full epochs do — and its owner never handed
    /// anyone its tag; the note's bucketed tag planted in a later epoch leaves no pair around it (it is a leaf) and the leaf
    /// fails; a keeper's forged pair (one leaf moved) fails its path; another bucket's pairs prove nothing for this note.
    #[test]
    fn b4_l7_a_note_received_while_away_proves_from_its_bucket_keepers_light_epochs() {
        let (nf, leaf) = (lanes(77), lanes(78));
        let beta = 4_321u64;
        // ⭐ U1: the keeper holds the 13-bit BUCKET (its range, its privacy set); the entry states the note's KEY WORD in it
        let b = Fa4::from_u64((beta << usdm_decider::whir_rec_block::BUCKET_SHIFT) | 1_234);
        let full: Vec<EpochRec> = (3..3 + LEAF_EPOCHS as u64).map(|e| epoch(e, (e == 3).then_some(leaf), None)).collect();
        let g0 = lanes(4_000_000);
        let ge = full.iter().try_fold(g0, |g, e| step_g(&g, e)).expect("the epochs step");
        let at = |ep: &EpochRec| ep.records.iter().enumerate().find_map(|(r, rec)| rec.iter().position(|l| *l == leaf).map(|p| (r, p)));
        let light: Vec<EpochRec> = full.iter().map(|ep| ep.bucket_light(beta, at(ep)).expect("a keeper's light epoch")).collect();
        assert!(light.iter().all(|e| e.tags.is_empty() && e.records.is_empty()), "the light epochs hold no tags and no leaves");
        let v = EpochLeafVals { entries: &[(nf, leaf, b)], g_start: g0, f_start: &[false], epochs: &light, force_created: None };
        let (bl, _, _, end, fe) = epoch_leaf_builder(1, Some(&v)).expect("the light leaf builds");
        assert!(bl.mismatch.is_none(), "⛔ the honest light leaf failed: {:?}", bl.mismatch);
        assert_eq!((end, fe), (ge, vec![true]), "⛔ the light leaf's end or creation is not the full epochs'");
        // spent in epoch 5: its bucketed tag is a leaf there, no pair surrounds it
        let key = crate::absence_ssa::bucketed_lanes(&crate::epoch_tag::tag_lanes(&nf, 5), b);
        let mut spent = full.clone();
        spent[2] = epoch(5, None, Some(key));
        let ls: Vec<EpochRec> = spent.iter().map(|ep| ep.bucket_light(beta, at(ep)).expect("light")).collect();
        let vs = EpochLeafVals { entries: &[(nf, leaf, b)], g_start: g0, f_start: &[false], epochs: &ls, force_created: None };
        let (bs, ..) = epoch_leaf_builder(1, Some(&vs)).expect("builds");
        assert!(bs.mismatch.is_some(), "⛔ LIE PASSED: a spent note proved absent from its keeper's pairs");
        // a forged pair: the low leaf of every pair moved by one lane
        let mut forged = light.clone();
        for w in &mut forged[1].light.as_mut().expect("light").run {
            w.low.next_value[7] += Fa4::ONE; // ⭐ SC6b: a run leaf moved — its path no longer reaches the root
        }
        let vf = EpochLeafVals { entries: &[(nf, leaf, b)], g_start: g0, f_start: &[false], epochs: &forged, force_created: None };
        let (bf, ..) = epoch_leaf_builder(1, Some(&vf)).expect("builds");
        assert!(bf.mismatch.is_some(), "⛔ LIE PASSED: a keeper's forged pair was taken");
        // a WITHHELD pair: epoch 4's run swapped for a run that does not surround this note's key (a real run of the tree,
        // so its paths hold): no honest step, the leaf fails (liveness, never a false absence). A run that DOES surround the
        // key proves a true absence whatever bucket it was cut for — soundness is the root's, not the bucket's.
        let key4 = crate::absence_ssa::bucketed_lanes(&crate::epoch_tag::tag_lanes(&nf, 4), b);
        let away = (1..8_000u64)
            .map(|d| (beta + d) % (1 << usdm_decider::whir_rec_block::BUCKET_BITS))
            .find_map(|bb| full[1].bucket_light(bb, None).filter(|l| l.light.as_ref().is_some_and(|x| crate::epoch_imt::absent_from_run(&x.run, &key4).is_none())))
            .expect("a run of epoch 4 that does not surround the key");
        let mut withheld = light.clone();
        withheld[1].light.as_mut().expect("light").run = away.light.expect("light").run;
        let vo = EpochLeafVals { entries: &[(nf, leaf, b)], g_start: g0, f_start: &[false], epochs: &withheld, force_created: None };
        let (bo, ..) = epoch_leaf_builder(1, Some(&vo)).expect("builds");
        assert!(bo.mismatch.is_some(), "⛔ LIE PASSED: a run without the note's pair proved it absent");
    }
}
