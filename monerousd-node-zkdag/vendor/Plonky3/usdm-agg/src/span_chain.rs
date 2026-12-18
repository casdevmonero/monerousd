// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol. It is NOT part of the Monero Project. Licensed under the Apache
// License, Version 2.0; see the LICENSE and NOTICE files at the repository root.
//! ⭐ PERFECT-CHAIN B1 — THE CANONICAL CHAIN'S SPAN FORM AND ITS SPAN LEAF (docs/PERFECT-CHAIN-PLAN-20261122.md §11).
//!
//! The chain, record by record and span by span (every node and every carrier computes exactly this):
//! * **record step** `c' = sponge(c ‖ L_i ‖ T_i ‖ end_aux(i))`: `L_i` the Merkle root of the record's [`REC_LEAVES`] output
//!   leaves in record order (fillers after the real ones), `T_i` the digest of its tags in order with their count. Both are
//!   eight lanes, so a record step is four permutations whatever the record holds.
//! * **span step**, after the record that closes a span (`(i + 1) mod SPAN_FIXED_RECORDS = 0`): `c'' = sponge(c' ‖ S ‖
//!   span_aux)`, `S` the root of the span's [`SortedSpan`] over every tag its records carry.
//!
//! The span leaf proves, for a list of entries over ONE whole aligned span: the chain from `C_start` to `C_end` (17 steps,
//! `L`, `T`, `S` as witnesses the chain's own end binds), every entry's nullifier ABSENT from `S` (one low-leaf step each,
//! [`sorted_span::emit_absence`]), and an entry's creation by its leaf's walk to the `L` of the record that made it. Its
//! statement is the one every carrier program states (`absence_ssa::abs_io`), so the merge, the reshape, the spend wrapper
//! and the node's door are unchanged.
//!
//! SOUND: `L`, `T` and `S` enter only through the chain, and the carrier's `C_end` must be a chain end the node holds, so a
//! wrong `S` (a tag left out) or a wrong `L` (a leaf put in) needs a Poseidon2 collision. Absence is laid for EVERY entry,
//! created or not: an uncreated entry's nullifier cannot be a tag (a note is spent only after it is made), and an empty
//! entry's is a domain image, so the honest prover always has its step.
//! SCALE: a leaf is 17 chain steps (≈ 68 permutations) plus, per entry, one absence step (141 builder ops) and one walk of
//! [`LEAF_DEPTH`] levels; nothing grows with the span's tags, the height or the bonded set (every loop here is bounded by
//! a fixed protocol shape: the span's 16 records, a record's 256 leaves, the list's entries).
//! AI RESISTANT: (a) — a proof every node checks; a lying prover meets a failed constraint or a chain end no node holds.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use usdm_decider::hiding_decider::Fa4;

use crate::absence_ssa::{abs_io, base, bit, end_aux, filler_tag, nfs_digest, Entry, Lanes};
use crate::sorted_span::{emit_absence, Absence, SortedSpan, DEPTH};
use crate::ssa::{comp_native, Addr, Builder, Ext, RATE};
use crate::tree_ssa::{sponge_addrs, sponge_words};

/// Records one span holds: a span leaf proves exactly one whole span, aligned to the chain (`index mod 16 = 0`). A fixed
/// protocol shape, the same at height 1 and at any height.
pub const SPAN_FIXED_RECORDS: usize = 16; // PRODUCTION-SCALE-REVIEWED: this IS the production span (canon_carrier_core::SPAN = 16, asserted equal by the node), not a sample
/// Output leaves one record holds (`cover::BLOCK_FIXED_NOTE_COUNT`; the node asserts the two are equal).
pub const REC_LEAVES: usize = 256;
/// The depth of a record's leaf tree: `2^LEAF_DEPTH = REC_LEAVES`.
pub const LEAF_DEPTH: usize = 8;
const _: () = assert!(1 << LEAF_DEPTH == REC_LEAVES, "a record's leaf tree is full");

/// One record as the span form reads it: its chain index, its admitted tags in order, its output leaves in order (each as
/// eight canonical lanes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpanRecord {
    pub index: u64,
    pub tags: Vec<Lanes>,
    pub leaves: Vec<Lanes>,
}

/// Does record `index` close a span?
#[must_use]
pub fn closes(index: u64) -> bool {
    (index + 1) % SPAN_FIXED_RECORDS as u64 == 0
}

/// The span record `index` belongs to.
#[must_use]
pub fn span_of(index: u64) -> u64 {
    index / SPAN_FIXED_RECORDS as u64
}

fn w(x: u64) -> Fa4 {
    Fa4::from_u32((x & 0x7FFF_FFFF) as u32)
}

/// The aux of a span step: the span's three 31-bit words, END, the span role (2), a domain word.
#[must_use]
pub fn span_aux(span: u64) -> Lanes {
    [w(span), w(span >> 31), w(span >> 62), Fa4::ONE, Fa4::from_u32(2), Fa4::ZERO, Fa4::ZERO, Fa4::from_u32(0x5350_4E31)]
}

/// A record's leaf tree, level 0: its leaves then fillers (`filler_tag(2^40 + position)`, the range the chunked form used).
/// `None` for more than [`REC_LEAVES`].
fn leaf_level(leaves: &[Lanes]) -> Option<Vec<Lanes>> {
    if leaves.len() > REC_LEAVES {
        return None;
    }
    let mut l = leaves.to_vec();
    l.extend_from_slice(&filler_levels()[0][leaves.len()..]); // filler_tag(2^40 + position), computed once
    Some(l)
}

#[cfg(test)]
std::thread_local! {
    static RECORD_TREES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn levels_of(leaves: &[Lanes]) -> Option<Vec<Vec<Lanes>>> {
    #[cfg(test)]
    RECORD_TREES.with(|n| n.set(n.get() + 1));
    // ⭐ FILLER-TREE (lane speed5-tests, 2026-12-09): a node whose span starts at or past the record's last leaf covers fillers
    // only, and the all-filler tree is a constant ([`filler_levels`]), so it is read, never hashed again. MEASURED why (`sample` of
    // the ui-live-coin-swaps quick proof, 12-09): `records_root → leaves_root → levels_of` under the runtime lock hashed 256 fillers
    // and 255 nodes for each of an epoch's 512 records (~261k permutations a close), and every RPC waited ~3 s behind it. The
    // levels are the same values as before, node for node (`the_filler_tree_levels_are_the_hashed_levels_at_every_leaf_count`).
    let mut levels = vec![leaf_level(leaves)?];
    let fill = filler_levels();
    let k = leaves.len();
    for d in 0..LEAF_DEPTH {
        let width = 1usize << (d + 1);
        let next: Vec<Lanes> = levels[d]
            .chunks_exact(2)
            .enumerate()
            .map(|(i, p)| if i * width >= k { fill[d + 1][i] } else { comp_native(&p[0], &p[1]) })
            .collect();
        levels.push(next);
    }
    Some(levels)
}

/// Every level of a record's leaf tree that holds NO leaf: level 0 the fillers ([`leaf_level`]'s), each level above their
/// compressions. A constant of the protocol, computed once a process (511 permutations, 16 KiB).
fn filler_levels() -> &'static [Vec<Lanes>] {
    static FILL: std::sync::OnceLock<Vec<Vec<Lanes>>> = std::sync::OnceLock::new();
    FILL.get_or_init(|| {
        let mut levels: Vec<Vec<Lanes>> = vec![(0..REC_LEAVES).map(|p| filler_tag((1 << 40) + p as u64)).collect()];
        for d in 0..LEAF_DEPTH {
            let next: Vec<Lanes> = levels[d].chunks_exact(2).map(|p| comp_native(&p[0], &p[1])).collect();
            levels.push(next);
        }
        levels
    })
}

/// Share the existing bounded block output memo with every record reader. One entry binds
/// the count and all canonical words in order, after any dead outputs have been mapped.
/// A reorg changes the input, a restart drops the memo, and at most OUTPUTS_ROOT_MAX
/// digest/root pairs survive. A sibling path always comes from the supplied leaves.
fn record_tree(leaves: &[Lanes], position: Option<usize>) -> Option<(Lanes, Vec<Lanes>)> {
    if leaves.len() > REC_LEAVES || position.is_some_and(|p| p >= REC_LEAVES) {
        return None;
    }
    let key = lanes_key("MUSD usdm-agg block outputs root v1: the leaves of one window block", leaves);
    let memo = outputs_root_memo();
    if position.is_none() {
        if let Some(root) = memo.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key) {
            return Some((*root, Vec::new()));
        }
    }
    let levels = levels_of(leaves)?;
    let root = levels[LEAF_DEPTH][0];
    let path = match position {
        Some(pos) => (0..LEAF_DEPTH).map(|d| levels[d][(pos >> d) ^ 1]).collect(),
        None => Vec::new(),
    };
    let mut m = memo.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if m.len() >= OUTPUTS_ROOT_MAX && !m.contains_key(&key) {
        m.clear();
    }
    m.insert(key, root);
    Some((root, path))
}

/// `L_i`: the root of a record's leaf tree.
#[must_use]
pub fn leaves_root(leaves: &[Lanes]) -> Option<Lanes> {
    record_tree(leaves, None).map(|(root, _)| root)
}

/// The siblings of leaf `pos`, from the leaf up.
#[must_use]
pub fn leaf_path(leaves: &[Lanes], pos: usize) -> Option<Vec<Lanes>> {
    record_tree(leaves, Some(pos)).map(|(_, path)| path)
}

/// ⭐⭐ FIN-FOLD-WINDOW-SHARDS — does `path` (from [`leaf_path`]) take `leaf` at `pos` to the record leaf root `root`?
#[must_use]
pub fn leaf_holds(leaf: &Lanes, pos: usize, path: &[Lanes], root: &Lanes) -> bool {
    if pos >= REC_LEAVES || path.len() != LEAF_DEPTH {
        return false;
    }
    let mut h = *leaf;
    let mut i = pos;
    for s in path {
        h = if i & 1 == 0 { comp_native(&h, s) } else { comp_native(s, &h) };
        i >>= 1;
    }
    &h == root
}

/// ⭐ SOLSTICE SC6 (a′) (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC6/SC7", decision (a′)) — THE COMBINED SPAN'S ROOT over k
/// shards' values (a record's leaf roots `L_{j,r}`, or a span's sorted roots `S_j`) as a tree over the 2^13 BUCKETS
/// (`whir_rec_block::BUCKET_BITS`): bucket b's slot holds the value of the shard that owns it — shard j owns buckets
/// [j·2^13/k, (j+1)·2^13/k), the shard rule `shard_imt::shard_of_lane0` read as ranges. Fixed depth 13 at every k, so the carrier's
/// path runs at the entry's own bucket with no shard count in any circuit (the slot IS its shard's value). Computed in O(k · 13):
/// a shard's run of identical slots collapses by self-merges of [`comp_native`]. `None` unless k is a power of two ≤ 2^13.
/// ⭐⭐ U1 (docs/SOLSTICE-AGGREGATE-DEEP-AUDIT-20261124.md "U1"): the tree is over the 2^24 KEY WORDS (`whir_rec_block::KEY_WORD_BITS`),
/// walked at the entry's key word itself, so a shard owns the run of words whose top log k bits are its index at every
/// k ≤ 2^24 (today's 2^13 buckets are its top 13 levels). Built in O(k · 24) by the same self-merged runs; a walk is 24
/// compressions (11 more than the 13-level tree). cons: +11 compressions a carrier walk.
pub const BUCKET_DEPTH: usize = usdm_decider::whir_rec_block::KEY_WORD_BITS as usize;

fn run_levels(k: usize) -> Option<usize> {
    (k > 0 && k.is_power_of_two() && k <= 1 << BUCKET_DEPTH).then(|| BUCKET_DEPTH - k.trailing_zeros() as usize)
}

fn self_merged(v: &Lanes, times: usize) -> Lanes {
    (0..times).fold(*v, |x, _| comp_native(&x, &x))
}

/// The bucket tree's root (see [`BUCKET_DEPTH`]).
#[must_use]
pub fn bucket_root(vals: &[Lanes]) -> Option<Lanes> {
    let runs = run_levels(vals.len())?;
    let mut level: Vec<Lanes> = vals.iter().map(|v| self_merged(v, runs)).collect();
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|p| comp_native(&p[0], &p[1])).collect();
    }
    Some(level[0])
}

/// Bucket `bucket`'s path in the bucket tree, siblings from the bottom up (always [`BUCKET_DEPTH`] of them).
#[must_use]
pub fn bucket_path(vals: &[Lanes], bucket: usize) -> Option<Vec<Lanes>> {
    let runs = run_levels(vals.len())?;
    if bucket >= 1 << BUCKET_DEPTH {
        return None;
    }
    let j = bucket >> runs;
    // inside the shard's run every sibling is the shard's own value merged to that level
    let mut out: Vec<Lanes> = (0..runs).map(|l| self_merged(&vals[j], l)).collect();
    let (mut level, mut i): (Vec<Lanes>, usize) = (vals.iter().map(|v| self_merged(v, runs)).collect(), j);
    while level.len() > 1 {
        out.push(level[i ^ 1]);
        level = level.chunks_exact(2).map(|p| comp_native(&p[0], &p[1])).collect();
        i >>= 1;
    }
    Some(out)
}

/// ⭐⭐ U1e-i — shard `j`'s SHARD-LEVEL siblings in the bucket tree over `vals` (one value a shard, k a power of two): the part of
/// every [`bucket_path`] inside shard j's run that does not repeat its own value — log₂ k siblings, from the run's top upward.
/// `None` past the shards or for a k that is not a power of two ≤ 2^[`BUCKET_DEPTH`].
#[must_use]
pub fn shard_siblings(vals: &[Lanes], j: usize) -> Option<Vec<Lanes>> {
    let runs = run_levels(vals.len())?;
    if j >= vals.len() {
        return None;
    }
    let (mut level, mut i): (Vec<Lanes>, usize) = (vals.iter().map(|v| self_merged(v, runs)).collect(), j);
    let mut out = Vec::new();
    while level.len() > 1 {
        out.push(level[i ^ 1]);
        level = level.chunks_exact(2).map(|p| comp_native(&p[0], &p[1])).collect();
        i >>= 1;
    }
    Some(out)
}

/// ⭐⭐ U1e-i — a bucket's path from its SHARD's value `v` (one of `k`) and that shard's [`shard_siblings`]: the self-merged run, then
/// the siblings — exactly [`bucket_path`] over every shard's value, from one shard's alone. `None` when `siblings` is not log₂ k long.
#[must_use]
pub fn bucket_path_of_shard(v: &Lanes, k: usize, siblings: &[Lanes]) -> Option<Vec<Lanes>> {
    let runs = run_levels(k)?;
    if siblings.len() != BUCKET_DEPTH - runs {
        return None;
    }
    let mut out: Vec<Lanes> = (0..runs).map(|l| self_merged(v, l)).collect();
    out.extend_from_slice(siblings);
    Some(out)
}

/// ⭐⭐ U1e-i — ONE SHARD's SIDE of a combined epoch close: its index, its `I_end` and `W`, and its shard-level siblings in the two
/// bucket trees (log₂ k each). SCALE: 2 + 2 log₂ k lanes (≤ 50 × 32 B at k = 2^24), constant in what the chain carries.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShardSide {
    pub shard: u64,
    pub i_end: Lanes,
    pub w: Lanes,
    pub i_sib: Vec<Lanes>,
    pub w_sib: Vec<Lanes>,
}

/// ⭐⭐ U1e-i — A CONSTANT-SIZE VIEW of an epoch's combined close over k shards: k, the three combined values (`bucket_root` of the
/// `I_end`s and of the `W`s, `combine_tags` of the `c''`s) and the sides of the shards a reader needs (a record's tags' and records'
/// shard), never every shard's close. Built by a holder of every close; checked by [`ShardView::holds`] (each side walks to its
/// combined value) and in circuit by the carrier leaf's own bucket-path checks. SCALE: ≤ 2 sides, constant in k beyond log₂ k.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShardView {
    pub k: u64,
    pub comb_i: Lanes,
    pub comb_w: Lanes,
    pub comb_c: Lanes,
    pub sides: Vec<ShardSide>,
}

impl ShardView {
    /// The view of `closes` (`(I_end, W, c'')` one a shard, in shard order) for the shards `wanted` (each once, in order given).
    #[must_use]
    pub fn of(closes: &[(Lanes, Lanes, Lanes)], wanted: &[u64]) -> Option<Self> {
        let col = |f: fn(&(Lanes, Lanes, Lanes)) -> Lanes| closes.iter().map(f).collect::<Vec<_>>();
        let (ies, ws, cs) = (col(|x| x.0), col(|x| x.1), col(|x| x.2));
        let mut sides = Vec::with_capacity(wanted.len());
        for &s in wanted {
            if sides.iter().any(|x: &ShardSide| x.shard == s) {
                continue;
            }
            let j = usize::try_from(s).ok()?;
            sides.push(ShardSide { shard: s, i_end: *ies.get(j)?, w: *ws.get(j)?, i_sib: shard_siblings(&ies, j)?, w_sib: shard_siblings(&ws, j)? });
        }
        Some(Self { k: closes.len() as u64, comb_i: bucket_root(&ies)?, comb_w: bucket_root(&ws)?, comb_c: combine_tags(&cs)?, sides })
    }

    /// Shard `s`'s side, if the view names it.
    #[must_use]
    pub fn side(&self, s: u64) -> Option<&ShardSide> {
        self.sides.iter().find(|x| x.shard == s)
    }

    /// Does every side walk to its combined values (at its shard's first bucket)?
    #[must_use]
    pub fn holds(&self) -> bool {
        let Ok(k) = usize::try_from(self.k) else { return false };
        let Some(runs) = run_levels(k) else { return false };
        self.sides.iter().all(|x| {
            let b = usize::try_from(x.shard).ok().filter(|&s| s < k).map(|s| s << runs);
            match (b, bucket_path_of_shard(&x.i_end, k, &x.i_sib), bucket_path_of_shard(&x.w, k, &x.w_sib)) {
                (Some(b), Some(pi), Some(pw)) => bucket_walk(&x.i_end, b, &pi) == self.comb_i && bucket_walk(&x.w, b, &pw) == self.comb_w,
                _ => false,
            }
        })
    }
}

/// The root a value reaches from bucket `bucket` up `path` (the circuit's walk, natively).
#[must_use]
pub fn bucket_walk(v: &Lanes, bucket: usize, path: &[Lanes]) -> Lanes {
    let (mut acc, mut i) = (*v, bucket);
    for sib in path {
        acc = if i & 1 == 0 { comp_native(&acc, sib) } else { comp_native(sib, &acc) };
        i >>= 1;
    }
    acc
}

/// The combined record's TAG digest over k shards' `T_{j,r}` (k = 1: the shard's own). Absence never reads it (a tag's shard is a
/// function of the tag, so its shard's sorted root alone decides it); it is the chain's binding of every shard's tags only.
/// ⭐⭐ U1e-h (FORMAT, Solstice): a TREE — the k values' bucket root ([`bucket_root`], the shape `I_end` and `W` combine by) under a
/// header naming k ([`tags_header`]) — never one sponge over every shard in order, so each group and node of the span-merge tree
/// carries its own subtree and is proven apart (`span_merge::group_values` / `join_values`); a sponge threaded shard to shard made
/// every group wait on every earlier one.
#[must_use]
pub fn combine_tags(ts: &[Lanes]) -> Option<Lanes> {
    match ts {
        [] => None,
        [one] => Some(*one),
        _ if !ts.len().is_power_of_two() => None,
        _ => Some(comp_native(&tags_header(ts.len()), &bucket_root(ts)?)),
    }
}

/// ⭐⭐ U1e-h — the header [`combine_tags`] puts over a tree of `k` values: `sponge([w(k), "CMBT"])`, a constant per width.
#[must_use]
pub fn tags_header(k: usize) -> Lanes {
    let mut words = vec![Fa4::ZERO; RATE];
    words[0] = w(k as u64);
    words[1] = Fa4::from_u32(0x434D_4254); // "CMBT"
    sponge_words(&words)
}

/// `T_i`: the digest of a record's tags, in order, their count first (so no two tag lists share it but by a collision).
#[must_use]
pub fn tags_digest(tags: &[Lanes]) -> Lanes {
    let mut words = vec![Fa4::ZERO; RATE];
    words[0] = w(tags.len() as u64);
    words[1] = Fa4::from_u32(0x5441_4731);
    words.extend(tags.iter().flat_map(|t| t.iter().copied()));
    sponge_words(&words)
}

/// One record step natively, from the record's two digests.
#[must_use]
pub fn record_step_of(c: &Lanes, l: &Lanes, t: &Lanes, index: u64) -> Lanes {
    let words: Vec<Fa4> = c.iter().chain(l).chain(t).copied().chain(end_aux(index)).collect();
    sponge_words(&words)
}

/// One record step natively. `None` for more than [`REC_LEAVES`] leaves.
#[must_use]
pub fn record_step(c: &Lanes, rec: &SpanRecord) -> Option<Lanes> {
    Some(record_step_of(c, &leaves_root(&rec.leaves)?, &tags_digest(&rec.tags), rec.index))
}

/// One span step natively, from the span's sorted root.
#[must_use]
pub fn span_step_of(c: &Lanes, s: &Lanes, span: u64) -> Lanes {
    let words: Vec<Fa4> = c.iter().chain(s).copied().chain(span_aux(span)).collect();
    sponge_words(&words)
}

/// `S`: the sorted root over every tag the span's records carry. `None` only past the span's tag bound.
///
/// ⭐ SPAN-ROOT MEMO (lane speed5-tests, 2026-12-09), the shape of [`window_root`]'s (A-F213b): a pure function of the tags, so
/// a root already built in this process is read back. MEASURED why (`sample` of the ui-live-coin-swaps quick proof, 12-09): every
/// DeFi cover's carrier leg absorbs its whole epoch (`canon_cover_leg → absorb_span → step_epoch → step_span`), rebuilding each of
/// 32 spans' sorted trees (`SortedSpan::build_at`) for every cover of every batch: 192 of the 199 samples under the leg. Keyed by
/// a blake3 of the tags in the order given (another order is another key and is built, never a wrong root); `None` is never
/// remembered. Bounded: [`SPAN_ROOT_MAX`] entries, cleared when full (a constant, whatever the height).
#[must_use]
pub fn span_root(tags: &[Lanes]) -> Option<Lanes> {
    let key = lanes_key("MUSD usdm-agg span root v1: the tags of one span, in the order given", tags);
    if let Some(r) = span_root_memo().lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key) {
        return Some(*r);
    }
    let r = SortedSpan::build(tags).map(|s| s.root())?;
    let mut m = span_root_memo().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if m.len() >= SPAN_ROOT_MAX {
        m.clear();
    }
    m.insert(key, r);
    Some(r)
}

const SPAN_ROOT_MAX: usize = 4096;

fn span_root_memo() -> &'static std::sync::Mutex<std::collections::HashMap<[u8; 32], Lanes>> {
    static SPAN_ROOT_MEMO: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<[u8; 32], Lanes>>> = std::sync::OnceLock::new();
    SPAN_ROOT_MEMO.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// A blake3 key of a list of lanes under `domain`: its length, then every lane's canonical word.
pub(crate) fn lanes_key(domain: &str, ls: &[Lanes]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(domain);
    h.update(&(ls.len() as u64).to_le_bytes());
    // Feed the identical canonical byte stream in 1 KiB batches. The fixed
    // scratch stays local to this call, independent of span size or height.
    let mut bytes = [[0u8; 4]; 256];
    for words in ls.as_flattened().chunks(bytes.len()) {
        let batch = &mut bytes[..words.len()];
        for (dst, x) in batch.iter_mut().zip(words) {
            *dst = x.as_canonical_u32().to_le_bytes();
        }
        h.update(batch.as_flattened());
    }
    *h.finalize().as_bytes()
}

/// Is `recs` one whole aligned span: [`SPAN_FIXED_RECORDS`] consecutive records from a multiple of it?
#[must_use]
pub fn whole_span(recs: &[SpanRecord]) -> bool {
    recs.len() == SPAN_FIXED_RECORDS
        && recs[0].index % SPAN_FIXED_RECORDS as u64 == 0
        && recs.iter().enumerate().all(|(j, r)| r.index == recs[0].index + j as u64)
}

/// The chain over one whole aligned span: its record steps, then its span step. `None` for anything else.
#[must_use]
pub fn step_span(c: &Lanes, recs: &[SpanRecord]) -> Option<Lanes> {
    if !whole_span(recs) {
        return None;
    }
    let mut c = *c;
    for r in recs {
        c = record_step(&c, r)?;
    }
    let tags: Vec<Lanes> = recs.iter().flat_map(|r| r.tags.iter().copied()).collect();
    Some(span_step_of(&c, &span_root(&tags)?, span_of(recs[0].index)))
}

/// ⭐ B1 (redesigned 2026-11-22, plan §20) — THE EPOCH: the leaf's unit. A leaf proves [`EPOCH_FIXED_SPANS`] whole aligned
/// spans, because MEASURED its cost is the family's 2^15 rows whatever its own work: a one-span leaf was 8.5 s for 16 records
/// (530 ms a record, 18 % of the old ~3 s), and 32 spans fit the same rows (~45k ops; t10 laid 74,935 in 2^14). 512 records
/// keep the last closed epoch end inside the node's 1,024-record judged window. A fixed protocol shape.
pub const EPOCH_FIXED_SPANS: usize = 32; // PRODUCTION-SCALE-REVIEWED: this IS the production epoch (32 spans of the production span), not a sample
/// Records one epoch holds.
pub const EPOCH_FIXED_RECORDS: usize = EPOCH_FIXED_SPANS * SPAN_FIXED_RECORDS;

/// Is `recs` one whole aligned epoch: [`EPOCH_FIXED_RECORDS`] consecutive records from a multiple of it?
#[must_use]
pub fn whole_epoch(recs: &[SpanRecord]) -> bool {
    recs.len() == EPOCH_FIXED_RECORDS
        && recs[0].index % EPOCH_FIXED_RECORDS as u64 == 0
        && recs.iter().enumerate().all(|(j, r)| r.index == recs[0].index + j as u64)
}

/// The chain over one whole aligned epoch: each of its spans stepped ([`step_span`]). `None` for anything else.
#[must_use]
pub fn step_epoch(c: &Lanes, recs: &[SpanRecord]) -> Option<Lanes> {
    if !whole_epoch(recs) {
        return None;
    }
    recs.chunks(SPAN_FIXED_RECORDS).try_fold(*c, |c, s| step_span(&c, s))
}

/// ⭐ B1b (plan §20) — THE OPEN EPOCH'S WINDOW ROOT `R`: a Merkle tree over the leaf roots `L_i` of the records after the last
/// closed epoch end, in order, padded with domain fillers to the epoch's [`EPOCH_FIXED_RECORDS`] (a disjoint filler range,
/// `filler_tag(2^41 + position)`). A note made in the open epoch proves its creation by one walk of [`TAIL_DEPTH`] levels
/// from its leaf to `R`; every node computes `R` from its own window, so `R` is a value the spender cannot choose.
pub const WINDOW_DEPTH: usize = 9;
const _: () = assert!(1 << WINDOW_DEPTH == EPOCH_FIXED_RECORDS, "the window tree holds one epoch's records");
/// The walk a tail-made note proves: [`LEAF_DEPTH`] levels to its record's `L`, then [`WINDOW_DEPTH`] to `R`.
pub const TAIL_DEPTH: usize = LEAF_DEPTH + WINDOW_DEPTH;

fn window_level(ls: &[Lanes]) -> Option<Vec<Lanes>> {
    if ls.len() > EPOCH_FIXED_RECORDS {
        return None;
    }
    let mut l = ls.to_vec();
    while l.len() < EPOCH_FIXED_RECORDS {
        l.push(filler_tag((1 << 41) + l.len() as u64));
    }
    Some(l)
}

/// `R` over the open epoch's record leaf roots (oldest first). `None` past one epoch.
/// ⛔⛔ A-F213b (lane eco, 2026-12-06; docs/AF213-FOLD-OFF-LOCK-DEEP-AUDIT-20261206.md) — COMPUTED ONCE PER DISTINCT INPUT. MEASURED (lap 4b,
/// rig ~/.usdmd-net-eco-cash, build net-eco3, macOS `sample` of node 0, window n0-18): 375 of the own-block graft's 1,586 samples under the
/// runtime lock were `respend_decide_at_fold` → `canon_absence_window_refusal_at` → `open_window` → this tree (and `block_window_root`'s
/// call of it): 511 compressions over the 512-slot window for each spend of the folded block, twice a spend, though a fold step's spends
/// share one record window and a handful of block windows; the pay guard failed tap and change on holds of 3,867 and 2,745 ms. The same
/// shape as `outputs_root_of`'s memo above (A-F213): a pure function of `ls`, remembered by blake3 over every lane, length-prefixed.
/// SOUND: the same leaves give the same root on every node and every call; a different leaf, order or count is a different key; past
/// one epoch is `None` before any key is read. SCALE: at most WINDOW_ROOT_MAX entries (32 B key + 32 B root: 256 KiB), emptied when full;
/// process-local, decides nothing; a restart lays each again. BORROWED: Bitcoin Core's signature cache (a pure check's result kept under
/// a hash of its whole input).
#[must_use]
pub fn window_root(ls: &[Lanes]) -> Option<Lanes> {
    if ls.len() > EPOCH_FIXED_RECORDS {
        return None;
    }
    let key = window_root_key(ls);
    if let Some(r) = window_root_memo().lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key) {
        return Some(*r);
    }
    let mut cur = window_level(ls)?;
    for _ in 0..WINDOW_DEPTH {
        cur = cur.chunks_exact(2).map(|p| comp_native(&p[0], &p[1])).collect();
    }
    let r = cur[0];
    let mut m = window_root_memo().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if m.len() >= WINDOW_ROOT_MAX {
        m.clear();
    }
    m.insert(key, r);
    Some(r)
}

const WINDOW_ROOT_MAX: usize = 4096;

fn window_root_memo() -> &'static std::sync::Mutex<std::collections::HashMap<[u8; 32], Lanes>> {
    static WINDOW_ROOT_MEMO: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<[u8; 32], Lanes>>> = std::sync::OnceLock::new();
    WINDOW_ROOT_MEMO.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn window_root_key(ls: &[Lanes]) -> [u8; 32] {
    lanes_key("MUSD usdm-agg window root v1: the record leaf roots of one open window", ls)
}

/// The uncached tree [`window_root`] remembers: the pin's reference.
#[cfg(test)]
fn window_root_uncached(ls: &[Lanes]) -> Option<Lanes> {
    let mut cur = window_level(ls)?;
    for _ in 0..WINDOW_DEPTH {
        cur = cur.chunks_exact(2).map(|p| comp_native(&p[0], &p[1])).collect();
    }
    Some(cur[0])
}

#[cfg(test)]
mod af213b_window_root_pins {
    use super::*;

    /// ⛔⛔ A-F213b: the remembered root is exactly the tree's, for the empty window, a partial one, a full one and a changed leaf; a
    /// window past one epoch is `None` (CONTROL: the uncached tree agrees on every case, and a changed leaf changes the root).
    /// TWO-PARTY-REVIEWED: a pure function's memo within one process; the two nodes that must derive the same window root are the rig's
    /// cash checks (pay, change, double-spend), owed on the build that carries it.
    #[test]
    fn af213b_the_window_root_memo_answers_exactly_the_trees_root() {
        let leaf = |i: u64| filler_tag(7_000 + i);
        let cases: Vec<Vec<Lanes>> = vec![Vec::new(), (0..3).map(leaf).collect(), (0..EPOCH_FIXED_RECORDS as u64).map(leaf).collect()];
        for ls in &cases {
            let want = window_root_uncached(ls);
            assert!(want.is_some());
            assert_eq!(window_root(ls), want, "the first call computes the tree's root");
            assert_eq!(window_root(ls), want, "the second call reads the memo and answers the same root");
        }
        let mut changed: Vec<Lanes> = (0..3).map(leaf).collect();
        changed[1] = leaf(99);
        assert_ne!(window_root(&changed), window_root(&cases[1]), "CONTROL: a changed leaf is a different key and a different root");
        assert_eq!(window_root(&changed), window_root_uncached(&changed));
        let over: Vec<Lanes> = (0..=EPOCH_FIXED_RECORDS as u64).map(leaf).collect();
        assert_eq!(window_root(&over), None, "past one epoch: None, never a remembered root");
    }

    /// ⭐ SPAN-ROOT MEMO: the remembered root is exactly the sorted tree's, for no tags, a few and a span's worth; read twice it
    /// answers the same; another order is the same root (S is a set's root) under another key; a changed tag is another root.
    #[test]
    fn the_span_root_memo_answers_exactly_the_sorted_trees_root() {
        let tag = |i: u64| filler_tag(31_000 + i);
        for n in [0u64, 1, 5, 64] {
            let tags: Vec<Lanes> = (0..n).map(tag).collect();
            let want = SortedSpan::build(&tags).map(|s| s.root());
            assert!(want.is_some(), "CALIBRATION: {n} tags build");
            assert_eq!(span_root(&tags), want, "the first call builds the tree's root ({n} tags)");
            assert_eq!(span_root(&tags), want, "the second call reads the memo and answers the same root ({n} tags)");
        }
        let fwd: Vec<Lanes> = (0..5).map(tag).collect();
        let rev: Vec<Lanes> = fwd.iter().rev().copied().collect();
        assert_eq!(span_root(&rev), span_root(&fwd), "another order: the same root");
        let mut changed = fwd.clone();
        changed[2] = tag(999);
        assert_ne!(span_root(&changed), span_root(&fwd), "CONTROL: a changed tag is another root");
        assert_eq!(span_root(&changed), SortedSpan::build(&changed).map(|s| s.root()));
    }

    /// The leaf tree as it was hashed before FILLER-TREE: every filler and every node, from nothing.
    fn levels_hashed(leaves: &[Lanes]) -> Vec<Vec<Lanes>> {
        let mut l = leaves.to_vec();
        while l.len() < REC_LEAVES {
            l.push(filler_tag((1 << 40) + l.len() as u64));
        }
        let mut levels = vec![l];
        for d in 0..LEAF_DEPTH {
            let next: Vec<Lanes> = levels[d].chunks_exact(2).map(|p| comp_native(&p[0], &p[1])).collect();
            levels.push(next);
        }
        levels
    }

    /// ⭐ FILLER-TREE: the levels read from the constant filler tree are the hashed levels node for node, at every leaf count
    /// that meets a node boundary differently (none, one, an odd count, a power of two and one past it, all but one, all); so the
    /// root, every leaf path and the walk all stand unchanged. Past [`REC_LEAVES`] stays `None`. CONTROL: a changed leaf changes
    /// the root, and a leaf that equals a filler at a filler's own position is still hashed as a leaf (the cut is by COUNT).
    #[test]
    fn the_filler_tree_levels_are_the_hashed_levels_at_every_leaf_count() {
        let leaf = |i: u64| filler_tag(9_000 + i);
        for k in [0usize, 1, 2, 3, 7, 8, 9, 64, 65, 127, 128, 129, 255, 256] {
            let leaves: Vec<Lanes> = (0..k as u64).map(leaf).collect();
            let want = levels_hashed(&leaves);
            assert_eq!(levels_of(&leaves), Some(want.clone()), "every level at {k} leaves");
            assert_eq!(leaves_root(&leaves), Some(want[LEAF_DEPTH][0]), "the root at {k} leaves");
            for pos in [0, k.saturating_sub(1), k, REC_LEAVES - 1].into_iter().filter(|p| *p < REC_LEAVES) {
                let path = leaf_path(&leaves, pos).expect("a path");
                assert!(leaf_holds(&want[0][pos], pos, &path, &want[LEAF_DEPTH][0]), "the path of {pos} at {k} leaves holds");
            }
        }
        let mut moved: Vec<Lanes> = (0..5).map(leaf).collect();
        let base = leaves_root(&moved);
        moved[4] = leaf(77);
        assert_ne!(leaves_root(&moved), base, "CONTROL: a changed last leaf changes the root");
        let as_filler: Vec<Lanes> = (0..3).map(|p| filler_tag((1 << 40) + p)).collect();
        assert_eq!(leaves_root(&as_filler), Some(levels_hashed(&as_filler)[LEAF_DEPTH][0]));
        assert_eq!(levels_of(&vec![leaf(0); REC_LEAVES + 1]), None, "past one record's leaves: None");
    }
}

/// The [`TAIL_DEPTH`]-level path of leaf `pos` of the open epoch's record `r` (`records`, oldest first): its leaf path, then its
/// record's path in the window tree; and its walk index `r · REC_LEAVES + pos`. `None` past the shapes.
#[must_use]
pub fn tail_path(records: &[Vec<Lanes>], r: usize, pos: usize) -> Option<(u64, Vec<Lanes>)> {
    let record = records.get(r)?;
    RecordRoots::new(records)?.path(record, r, pos)
}

/// Derived once for an immutable batch. At most one public digest per
/// record in one window. No persisted state or sharing across rewinds.
pub(crate) struct RecordRoots(Vec<Lanes>);

impl RecordRoots {
    pub(crate) fn new(records: &[Vec<Lanes>]) -> Option<Self> {
        if records.len() > EPOCH_FIXED_RECORDS { return None; }
        records.iter().map(|l| leaves_root(l)).collect::<Option<_>>().map(Self)
    }

    pub(crate) fn full_root(&self) -> Option<Lanes> {
        if self.0.len() != EPOCH_FIXED_RECORDS { return None; }
        window_root(&self.0)
    }

    pub(crate) fn path(&self, record: &[Lanes], r: usize, pos: usize) -> Option<(u64, Vec<Lanes>)> {
        let root = self.0.get(r)?;
        let mut path = leaf_path(record, pos)?;
        if leaves_root(record)? != *root { return None; }
        let mut level = window_level(&self.0)?;
        let mut i = r;
        for _ in 0..WINDOW_DEPTH {
            path.push(level[i ^ 1]);
            level = level.chunks_exact(2).map(|p| comp_native(&p[0], &p[1])).collect();
            i >>= 1;
        }
        Some(((r * REC_LEAVES + pos) as u64, path))
    }
}

// ── ⭐ CERT-SETTLE-CARRY T1 (docs/CERT-SETTLE-CARRY-DEEP-AUDIT-20261128.md §C12b REVISED) — THE TAIL REACHES THE UNFOLDED WINDOW TOO ─────
//
// A note made by a payment whose block has grafted but not folded is in no record yet. The tail's stated root becomes
// `R* = comp(R, W)`: `R` the open epoch's records (as today), `W` the window of the blocks in a recent block X0's past within the
// record path's wait (`Node::cert_window_of`), each block's leaf the root of its PUBLISHED payment outputs in the record's own leaf
// shape ([`leaves_root`]) and the window over those roots in BLOCK-ID order (a set, never an order: §6). A note of a record walks left
// at the last level (index bit `TAIL_DEPTH` 0, sibling `W`), a note of a window block walks right (bit 1, sibling `R`): one walk, one
// statement, which half is private. At the FOLD the node rebuilds `W` APPLIED: an output no canonical record carries (its payment
// lost) is a dead filler, so a spend stands only on an applied output.

/// The levels of the tail's walk once it reaches the unfolded window: the record tail's, plus the one `comp(R, W)`.
pub const TAIL_STAR_DEPTH: usize = TAIL_DEPTH + 1;

/// ⭐ A block's window leaf: the root of its published payment outputs in a record's leaf shape, every output `dead` says lost replaced
/// by a dead filler (a value no note leaf takes). `None` past [`REC_LEAVES`] outputs.
#[must_use]
pub fn block_outputs_root(outs: &[Lanes], dead: &dyn Fn(&Lanes) -> bool) -> Option<Lanes> {
    let l: Vec<Lanes> = outs.iter().enumerate().map(|(i, o)| if dead(o) { crate::absence_ssa::filler_tag((1 << 42) + i as u64) } else { *o }).collect();
    leaves_root(&l)
}

const OUTPUTS_ROOT_MAX: usize = 8192;

fn outputs_root_memo() -> &'static std::sync::Mutex<std::collections::HashMap<[u8; 32], Lanes>> {
    static OUTPUTS_ROOT_MEMO: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<[u8; 32], Lanes>>> = std::sync::OnceLock::new();
    OUTPUTS_ROOT_MEMO.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// ⭐ The unfolded window `W` over `(block id, block window leaf)` rows: the leaves in block-id order, the record window's shape
/// ([`window_root`]). `None` past one window or with one id twice.
#[must_use]
pub fn block_window_root(rows: &[([u8; 32], Lanes)]) -> Option<Lanes> {
    let mut r = rows.to_vec();
    r.sort_by(|a, b| a.0.cmp(&b.0));
    if r.windows(2).any(|w| w[0].0 == w[1].0) {
        return None;
    }
    let ls: Vec<Lanes> = r.iter().map(|x| x.1).collect();
    window_root(&ls)
}

/// ⭐ The tail's stated root: `R* = comp(R, W)`.
#[must_use]
pub fn tail_root_star(r: &Lanes, w: &Lanes) -> Lanes {
    comp_native(r, w)
}

/// The [`TAIL_STAR_DEPTH`]-level walk of a RECORD's note (the tail path, then `W`): index unchanged, bit `TAIL_DEPTH` 0.
#[must_use]
pub fn tail_star_path_record(records: &[Vec<Lanes>], r: usize, pos: usize, w: &Lanes) -> Option<(u64, Vec<Lanes>)> {
    let (i, mut path) = tail_path(records, r, pos)?;
    path.push(*w);
    Some((i, path))
}

/// The [`TAIL_STAR_DEPTH`]-level walk of an output of a WINDOW block: its leaf path in the block's outputs, the block's path in the
/// window (`rows` as [`block_window_root`] takes them), then `R`; bit `TAIL_DEPTH` 1. `None` past the shapes or for a block not in `rows`.
#[must_use]
pub fn tail_star_path_block(rows: &[([u8; 32], Lanes)], id: &[u8; 32], outs: &[Lanes], pos: usize, r: &Lanes) -> Option<(u64, Vec<Lanes>)> {
    let mut sorted = rows.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let bi = sorted.iter().position(|x| &x.0 == id)?;
    let mut path = leaf_path(outs, pos)?;
    let ls: Vec<Lanes> = sorted.iter().map(|x| x.1).collect();
    let mut level = window_level(&ls)?;
    let mut i = bi;
    for _ in 0..WINDOW_DEPTH {
        path.push(level[i ^ 1]);
        level = level.chunks_exact(2).map(|p| comp_native(&p[0], &p[1])).collect();
        i >>= 1;
    }
    path.push(*r);
    Some(((1u64 << TAIL_DEPTH) | (bi * REC_LEAVES + pos) as u64, path))
}

/// The root a walk from `leaf` at `index` along `path` reaches (the circuit's walk, natively).
#[must_use]
pub fn walk_root(leaf: &Lanes, index: u64, path: &[Lanes]) -> Lanes {
    let mut cur = *leaf;
    let mut i = index;
    for s in path {
        cur = if i & 1 == 1 { comp_native(s, &cur) } else { comp_native(&cur, s) };
        i >>= 1;
    }
    cur
}

/// The created bits a span sets: an entry not yet created whose leaf is among the span's outputs.
#[must_use]
pub fn created_in(entries: &[Entry], f_start: &[bool], recs: &[SpanRecord]) -> Vec<bool> {
    entries.iter().zip(f_start).map(|((_, leaf, _), &fs)| !fs && recs.iter().any(|r| r.leaves.contains(leaf))).collect()
}

/// The span leaf's values (absent: the statement-only build every verifier makes, zeros throughout).
pub struct SpanLeafVals<'a> {
    pub entries: &'a [Entry],
    pub c_start: Lanes,
    pub f_start: &'a [bool],
    pub recs: &'a [SpanRecord],
    /// A dishonest prover's created bits (tamper pins only; `None` on every honest path).
    pub force_created: Option<&'a [bool]>,
}

/// An absence witness of the right shape that proves nothing: the statement-only build lays it, and so does a prover that
/// holds no honest step, where the walk's root check records a failed constraint and no proof is made (it fails closed).
fn blank_absence() -> Absence {
    Absence { pos: 0, low: [Fa4::ZERO; RATE], high: [Fa4::ZERO; RATE], low_path: vec![[Fa4::ZERO; RATE]; DEPTH], high_path: vec![[Fa4::ZERO; RATE]; DEPTH] }
}

/// What the native pass hands the circuit.
struct Native {
    list: Lanes,
    cs: Lanes,
    ce: Lanes,
    fs: Vec<bool>,
    fe: Vec<bool>,
    created: Vec<bool>,
    idx: Vec<u64>,
    ls: Vec<Lanes>,
    ts: Vec<Lanes>,
    /// per span of the epoch: its sorted root and its span index
    s: Vec<Lanes>,
    span: Vec<u64>,
    /// per entry, per span: its absence step against that span's root
    abs: Vec<Vec<Absence>>,
    /// per entry: (record, position, path) of its creation (record 0, position 0, zeros when not created here)
    mem: Vec<(usize, u64, Vec<Lanes>)>,
}

fn native(k: usize, v: &SpanLeafVals<'_>) -> Result<Native, String> {
    if v.entries.len() != k || v.f_start.len() != k || !whole_epoch(v.recs) {
        return Err("the epoch leaf's values are not its kind's (k entries over one whole aligned epoch)".into());
    }
    let ls: Vec<Lanes> = v.recs.iter().map(|r| leaves_root(&r.leaves)).collect::<Option<_>>().ok_or("a record holds more leaves than its shape")?;
    let ts: Vec<Lanes> = v.recs.iter().map(|r| tags_digest(&r.tags)).collect();
    let mut s = Vec::with_capacity(EPOCH_FIXED_SPANS);
    let mut span = Vec::with_capacity(EPOCH_FIXED_SPANS);
    let mut abs: Vec<Vec<Absence>> = vec![Vec::with_capacity(EPOCH_FIXED_SPANS); k];
    let mut c = v.c_start;
    for (sp, chunk) in v.recs.chunks(SPAN_FIXED_RECORDS).enumerate() {
        let tags: Vec<Lanes> = chunk.iter().flat_map(|r| r.tags.iter().copied()).collect();
        let tree = SortedSpan::build(&tags).ok_or("a span holds more tags than its bound")?;
        for (j, r) in chunk.iter().enumerate() {
            let at = sp * SPAN_FIXED_RECORDS + j;
            c = record_step_of(&c, &ls[at], &ts[at], r.index);
        }
        let si = span_of(chunk[0].index);
        c = span_step_of(&c, &tree.root(), si);
        // an entry whose epoch tag a span carries has no honest step: it is laid blank and the proof fails closed.
        // ⭐ B4: the key is the note's tag for THIS epoch (`epoch_tag`, a canonical digest tag is its own span key), never
        // its nullifier
        let e = v.recs[0].index / EPOCH_FIXED_RECORDS as u64;
        for (j, (nf, _, beta)) in v.entries.iter().enumerate() {
            // ⭐ B4 layer 7: the key is the note's tag in its bucket
            abs[j].push(tree.absence(&crate::absence_ssa::bucketed_lanes(&crate::epoch_tag::tag_lanes(nf, e), *beta)).unwrap_or_else(blank_absence));
        }
        s.push(tree.root());
        span.push(si);
    }
    let created = v.force_created.map_or_else(|| created_in(v.entries, v.f_start, v.recs), <[bool]>::to_vec);
    let fe: Vec<bool> = v.f_start.iter().zip(&created).map(|(a, b)| *a || *b).collect();
    let mut mem = Vec::with_capacity(k);
    for (j, (_, leaf, _)) in v.entries.iter().enumerate() {
        let at = if created[j] { v.recs.iter().enumerate().find_map(|(r, rec)| rec.leaves.iter().position(|l| l == leaf).map(|p| (r, p))) } else { None };
        mem.push(match at {
            Some((r, p)) => (r, p as u64, leaf_path(&v.recs[r].leaves, p).ok_or("a leaf position past the record")?),
            None => (0, 0, vec![[Fa4::ZERO; RATE]; LEAF_DEPTH]),
        });
    }
    Ok(Native {
        list: nfs_digest(v.entries),
        cs: v.c_start,
        ce: c,
        fs: v.f_start.to_vec(),
        fe,
        created,
        idx: v.recs.iter().map(|r| r.index).collect(),
        ls,
        ts,
        s,
        span,
        abs,
        mem,
    })
}

fn blank(k: usize) -> Native {
    let z = [Fa4::ZERO; RATE];
    Native {
        list: z,
        cs: z,
        ce: z,
        fs: vec![false; k],
        fe: vec![false; k],
        created: vec![false; k],
        idx: vec![0; EPOCH_FIXED_RECORDS],
        ls: vec![z; EPOCH_FIXED_RECORDS],
        ts: vec![z; EPOCH_FIXED_RECORDS],
        s: vec![z; EPOCH_FIXED_SPANS],
        span: vec![0; EPOCH_FIXED_SPANS],
        abs: (0..k).map(|_| (0..EPOCH_FIXED_SPANS).map(|_| blank_absence()).collect()).collect(),
        mem: (0..k).map(|_| (0, 0, vec![z; LEAF_DEPTH])).collect(),
    }
}

fn arr(v: &[Addr]) -> [Addr; RATE] {
    v[..RATE].try_into().expect("eight lanes")
}

/// Assert an aux's role lanes: END (lane 3) is 1, the role (lane 4) is `role`, lanes 5 and 6 are 0. The index and domain
/// lanes are bound by the chain's end.
fn assert_role(b: &mut Builder, xa: &[Addr], role: u32) {
    b.assert_eq(base(xa[3]), Ext::ONE);
    let mut r = base(xa[4]);
    for _ in 0..role {
        r = b.sub(r, Ext::ONE);
    }
    b.assert_eq(r, Ext::ZERO);
    b.assert_eq(base(xa[5]), Ext::ZERO);
    b.assert_eq(base(xa[6]), Ext::ZERO);
}

/// ⭐ B1 — THE SPAN LEAF's program over `k` entries and one whole span; returns the builder and the statement
/// `(list digest, C_start, C_end, F_end)`.
#[allow(clippy::type_complexity)]
pub fn span_leaf_builder(k: usize, vals: Option<&SpanLeafVals<'_>>) -> Result<(Builder, Lanes, Lanes, Lanes, Vec<bool>), String> {
    if k == 0 {
        return Err("a span leaf states at least one entry".into());
    }
    let n = match vals {
        Some(v) => native(k, v)?,
        None => blank(k),
    };
    let mut b = Builder::new();
    let zero = [Fa4::ZERO; RATE];
    let io_v = if vals.is_some() { abs_io(&n.list, &n.cs, &n.ce, &n.fs, &n.fe) } else { zero };
    let io = b.public_vals(&io_v);
    // the entries and their digest
    let e_words: Vec<Fa4> = match vals {
        Some(v) => v.entries.iter().flat_map(crate::absence_ssa::entry_words).collect(),
        None => vec![Fa4::ZERO; k * crate::absence_ssa::ENTRY_W],
    };
    let ea = b.load(&e_words);
    let list_d = sponge_addrs(&mut b, &ea);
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
    // the chain, span by span: sixteen record steps (L, T, END aux), then the span step (S, span aux); and every entry's
    // nullifier absent from each span's sorted root
    let cs = b.load(&n.cs);
    let mut cur: [Addr; RATE] = arr(&cs);
    let mut l_addrs: Vec<[Addr; RATE]> = Vec::with_capacity(EPOCH_FIXED_RECORDS);
    // ⭐ B4: each entry's absence key for this epoch, set at the first span from ITS chain-bound aux words (which also
    // asserts the leaf opens an epoch, so no leaf can state another epoch's tag for these spans)
    let mut keys: Vec<[Addr; RATE]> = Vec::with_capacity(k);
    for sp in 0..EPOCH_FIXED_SPANS {
        for r in sp * SPAN_FIXED_RECORDS..(sp + 1) * SPAN_FIXED_RECORDS {
            let la = arr(&b.load(&n.ls[r]));
            let ta = b.load(&n.ts[r]);
            let xa = b.load(&end_aux(n.idx[r]));
            assert_role(&mut b, &xa, 1);
            let words: Vec<Addr> = cur.iter().chain(&la).chain(&ta).chain(&xa).copied().collect();
            cur = sponge_addrs(&mut b, &words);
            l_addrs.push(la);
        }
        let sa = arr(&b.load(&n.s[sp]));
        let ya = b.load(&span_aux(n.span[sp]));
        assert_role(&mut b, &ya, 2);
        let words: Vec<Addr> = cur.iter().chain(&sa).chain(&ya).copied().collect();
        cur = sponge_addrs(&mut b, &words);
        if sp == 0 {
            for j in 0..k {
                let nf = arr(&ea[j * crate::absence_ssa::ENTRY_W..j * crate::absence_ssa::ENTRY_W + RATE]);
                let mut key = crate::epoch_tag::emit_tag(&mut b, nf, ya[0], ya[1], ya[2]);
                key[0] = crate::absence_ssa::emit_bucket_lane(&mut b, ea[j * crate::absence_ssa::ENTRY_W + 2 * RATE]); // ⭐ B4 layer 7
                keys.push(key);
            }
        }
        for j in 0..k {
            emit_absence(&mut b, sa, &keys[j], &n.abs[j][sp]);
        }
    }
    // CREATION: a created entry's leaf walks to the L of the one record a one-hot selector names; an uncreated entry's
    // selector is all zero and its walk is multiplied away
    for j in 0..k {
        let c = base(cra[j]);
        let (r_v, pos_v) = (n.mem[j].0, n.mem[j].1);
        let ha = b.load(&(0..EPOCH_FIXED_RECORDS).map(|r| bit(n.created[j] && r == r_v)).collect::<Vec<_>>());
        let mut sum = Ext::ZERO;
        let mut sel = [Ext::ZERO; RATE];
        for r in 0..EPOCH_FIXED_RECORDS {
            let h = base(ha[r]);
            let nh = b.sub(Ext::ZERO, h);
            b.assert_mul_add_zero(h, h, nh); // h² − h = 0
            sum = b.add(sum, h);
            for l in 0..RATE {
                sel[l] = b.mul_add(h, base(l_addrs[r][l]), sel[l]);
            }
        }
        b.assert_eq(sum, c); // one record when created, none when not
        let leaf = arr(&ea[j * crate::absence_ssa::ENTRY_W + RATE..j * crate::absence_ssa::ENTRY_W + 2 * RATE]);
        let pa = b.load(&[Fa4::from_u64(pos_v)])[0];
        let (mut walk, mut ix) = (leaf, pa);
        for lvl in 0..LEAF_DEPTH {
            let sib = arr(&b.load(&n.mem[j].2[lvl]));
            let (nx, i2, _) = b.comp(walk, sib, ix, crate::ssa::ONE, Fa4::ONE, None);
            walk = nx;
            ix = i2;
        }
        b.assert_eq(base(ix), Ext::ZERO); // a position below REC_LEAVES
        for l in 0..RATE {
            let ns = b.sub(Ext::ZERO, sel[l]);
            b.assert_mul_add_zero(c, base(walk[l]), ns); // created ⇒ the walk's root is that record's L
        }
    }
    // io = sponge(list ‖ C_start ‖ C_end ‖ F_start ‖ F_end)
    let words: Vec<Addr> =
        list_d.iter().copied().chain(cs.iter().copied()).chain(cur.iter().copied()).chain(fsa.iter().copied()).chain(fe.iter().map(|e| e.0[0])).collect();
    let d = sponge_addrs(&mut b, &words);
    for l in 0..RATE {
        b.assert_eq(base(d[l]), base(io[l]));
    }
    Ok((b, n.list, n.cs, n.ce, n.fe))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::absence_u::empty_entry;

    #[test]
    fn lanes_key_preserves_canonical_stream() {
        let domain = "MUSD usdm-agg object sponge v1";
        let mut input: Vec<_> = (0..705).map(lanes).collect();
        for n in [0, 1, 31, 32, 33, 63, 64, 65, 256, 704, 705] {
            let mut bytes = (n as u64).to_le_bytes().to_vec();
            for x in input[..n].as_flattened() {
                bytes.extend_from_slice(&x.as_canonical_u32().to_le_bytes());
            }
            assert_eq!(lanes_key(domain, &input[..n]), blake3::derive_key(domain, &bytes));
        }
        let key = lanes_key(domain, &input);
        assert_ne!(key, lanes_key("other", &input));
        input.swap(31, 32);
        assert_ne!(key, lanes_key(domain, &input));
        input.swap(31, 32);
        input[704][RATE - 1] += Fa4::ONE;
        assert_ne!(key, lanes_key(domain, &input));
    }

    /// The production record: a full cover of tags.
    const TAGS_PER_RECORD: usize = 256;

    fn lanes(i: u64) -> Lanes {
        // splitmix64: a deterministic spread of test values (a fixture only, never a protocol value)
        let mix = |mut z: u64| {
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        core::array::from_fn(|j| Fa4::from_u32((mix(i.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(j as u64 + 1)) as u32) & 0x3FFF_FFFF))
    }

    fn epoch(first: u64) -> Vec<SpanRecord> {
        (0..EPOCH_FIXED_RECORDS as u64)
            .map(|j| {
                let i = first + j;
                SpanRecord {
                    index: i,
                    tags: (0..TAGS_PER_RECORD as u64).map(|t| lanes(i * 10_000 + t + 1)).collect(),
                    leaves: (0..REC_LEAVES as u64).map(|t| lanes((i + 1) * 1_000_000 + t)).collect(),
                }
            })
            .collect()
    }

    #[test]
    fn record_roots_are_shared_by_the_carrier_epoch_and_tail() {
        let recs = epoch(770 * EPOCH_FIXED_RECORDS as u64);
        let mut records: Vec<_> = recs.iter().map(|rec| rec.leaves.clone()).collect();
        let expected: Vec<_> = records.iter().map(|l| levels_of(l).expect("record")[LEAF_DEPTH][0]).collect();
        let root = window_root_uncached(&expected).expect("complete epoch");
        let take = || RECORD_TREES.with(|n| n.replace(0));
        take();
        let mut c = lanes(917);
        for (rec, l) in recs.iter().zip(&expected) {
            let next = record_step(&c, rec).expect("carrier step");
            assert_eq!(next, record_step_of(&c, l, &tags_digest(&rec.tags), rec.index));
            c = next;
        }
        let steps = take();
        let roots: Vec<_> = records.iter().map(|l| leaves_root(l).expect("open record")).collect();
        assert_eq!(roots, expected);
        assert_eq!(window_root(&roots), Some(root));
        let open = take();
        assert_eq!(crate::epoch_chain::records_root(&records), Some(root));
        let close = take();
        let (index, path) = tail_path(&records, 99, 17).expect("record path");
        assert_eq!(walk_root(&records[99][17], index, &path), root);
        let tail = take();
        assert_eq!(block_outputs_root(&records[99], &|_| false), Some(expected[99]));
        let block = take();
        eprintln!("record trees built: steps={steps}, open={open}, epoch={close}, tail={tail}, block={block}");
        records[99][17][7] += Fa4::ONE;
        let changed = crate::epoch_chain::records_root(&records).expect("changed record");
        assert_ne!(changed, root);
        assert_ne!(walk_root(&recs[99].leaves[17], index, &path), changed);
        assert_eq!(leaves_root(&records[99]), Some(levels_of(&records[99]).expect("changed tree")[LEAF_DEPTH][0]));
        records[99].push(lanes(4));
        assert_eq!(crate::epoch_chain::records_root(&records), None);
        assert_eq!((open, close, tail, block), (0, 0, 1, 0), "only the path needs its record tree rebuilt");
    }

    fn lay(k: usize, v: &SpanLeafVals<'_>) -> (Option<String>, usize, Lanes, Vec<bool>) {
        let (b, _, _, ce, fe) = span_leaf_builder(k, Some(v)).expect("the leaf lays");
        (b.mismatch.clone(), b.ops.len(), ce, fe)
    }

    /// B1's span leaf on the builder, at the production span (16 records of 256 tags and 256 leaves): an honest leaf lays
    /// with no failed constraint and steps to the chain's own end; a note made in the span sets its bit by its walk; every
    /// lie fails a constraint — a nullifier the span carries, a creation bit claimed for a leaf the span never made — and a
    /// partial span is refused.
    #[test]
    fn b1_a_span_leaf_proves_absence_and_creation_and_refuses_every_lie() {
        let recs = epoch(512);
        let g = lanes(7);
        let made = recs[5].leaves[3];
        let held = (lanes(900_001), lanes(900_002), Fa4::ZERO); // created before the span, never spent
        let fresh = (lanes(900_003), made, Fa4::ZERO); // made in record 5
        let entries = vec![held, fresh, empty_entry(2)];
        let v = SpanLeafVals { entries: &entries, c_start: g, f_start: &[true, false, false], recs: &recs, force_created: None };
        let t0 = std::time::Instant::now();
        let (m, ops, ce, fe) = lay(3, &v);
        assert!(m.is_none(), "⛔ the honest span leaf failed a constraint: {m:?}");
        assert_eq!(ce, step_epoch(&g, &recs).expect("a whole epoch steps"), "⛔ the leaf's end is not the chain's end");
        assert_eq!(fe, vec![true, true, false], "⛔ the made note's bit did not set");
        eprintln!("[b1] epoch leaf: 3 entries over {EPOCH_FIXED_RECORDS} records of {TAGS_PER_RECORD} tags = {ops} builder ops, laid in {:?}", t0.elapsed());
        // a note whose epoch tag the span carries (⭐ B4: the record carries the tag, never the nullifier)
        let spent = (lanes(900_003), lanes(900_004), Fa4::ZERO);
        let mut recs2 = recs.clone();
        recs2[9].tags[17] = crate::absence_ssa::tag_lanes_b0(&spent.0, recs2[0].index / EPOCH_FIXED_RECORDS as u64);
        let e2 = vec![spent, fresh, empty_entry(2)];
        let v2 = SpanLeafVals { entries: &e2, c_start: g, f_start: &[true, false, false], recs: &recs2, force_created: None };
        assert!(lay(3, &v2).0.is_some(), "⛔ a spent nullifier proved absent");
        // a creation claimed for a leaf the span never made
        let ghost = (lanes(900_005), lanes(900_006), Fa4::ZERO);
        let e3 = vec![held, ghost, empty_entry(2)];
        let v3 = SpanLeafVals { entries: &e3, c_start: g, f_start: &[true, false, false], recs: &recs, force_created: Some(&[false, true, false]) };
        assert!(lay(3, &v3).0.is_some(), "⛔ a leaf the span never made set its created bit");
        // a span with a record missing is not a span
        let short = &recs[..EPOCH_FIXED_RECORDS - 1];
        let v4 = SpanLeafVals { entries: &entries, c_start: g, f_start: &[true, false, false], recs: short, force_created: None };
        assert!(span_leaf_builder(3, Some(&v4)).is_err(), "⛔ a partial span laid as a leaf");
    }

    /// The chain's form, at the production span: every part of a record and of the span moves the end, and the span's tag
    /// ORDER does not move S.
    #[test]
    fn b1_the_span_chain_binds_every_part_and_not_the_tag_order() {
        let recs = epoch(0);
        let g = lanes(1);
        let e = step_epoch(&g, &recs).expect("a whole epoch steps");
        let mut t = recs.clone();
        t[3].tags[1] = lanes(42);
        assert_ne!(step_epoch(&g, &t), Some(e), "a tag is part of the chain");
        let mut l = recs.clone();
        l[3].leaves[0] = lanes(43);
        assert_ne!(step_epoch(&g, &l), Some(e), "a leaf is part of the chain");
        let mut d = recs.clone();
        d[2].tags.pop();
        assert_ne!(step_epoch(&g, &d), Some(e), "a dropped tag moves the chain");
        assert!(step_epoch(&g, &epoch(16)).is_none(), "an unaligned epoch is refused");
        let mut tags: Vec<Lanes> = recs.iter().flat_map(|r| r.tags.iter().copied()).collect();
        let s1 = span_root(&tags);
        tags.reverse();
        assert_eq!(s1, span_root(&tags), "S does not depend on the order the tags are handed in");
    }
}

#[cfg(test)]
mod sc6_combine_tests {
    use super::*;

    /// ⭐ SC6 (a′) — THE BUCKET TREE: every bucket's value walks to the root along its path at every k, and the value it carries
    /// is its OWNER's (the shard rule's range); a value moved in one shard changes the root; the path is always 13 siblings; a
    /// count that is not a power of two combines nothing. CALIBRATION: k = 1 and k = 2^13 (one bucket a shard).
    #[test]
    fn sc6_the_bucket_tree_holds_each_shards_value_at_its_buckets() {
        let lanes = |k: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64((k * 0x9E37 + i as u64 * 7919 + 5) % 2_130_706_433)) };
        assert_eq!(combine_tags(&[lanes(2)]), Some(lanes(2)), "CALIBRATION: one shard's tags are its own digest");
        // ⭐ U1: the tree is over the 2^24 key words; k = 2^13 (one bucket a shard) and k = 2^14 (each bucket refined into two
        // shards by its first refining bit) are the widths either side of the old ceiling
        let s = usdm_decider::whir_rec_block::BUCKET_SHIFT;
        for k in [1usize, 2, 4, 16, 1 << 13, 1 << 14] {
            let vals: Vec<Lanes> = (0..k as u64).map(|j| lanes(10 + j)).collect();
            let root = bucket_root(&vals).expect("a power of two");
            let words = [0usize, 1, 4095 << s, 4096 << s, 8191 << s, (8191 << s) | 2047, (4096 << s) | 1024];
            for bucket in words.into_iter().chain(core::iter::once((k - 1) << (BUCKET_DEPTH - k.trailing_zeros() as usize))) {
                let owner = crate::shard_imt::shard_of_lane0(bucket as u64, k.trailing_zeros());
                let path = bucket_path(&vals, bucket).expect("a path");
                assert_eq!(path.len(), BUCKET_DEPTH, "⛔ the path is not the tree's fixed depth");
                assert_eq!(bucket_walk(&vals[owner], bucket, &path), root, "⛔ bucket {bucket}'s owner {owner} does not walk to the root at k = {k}");
                if k > 1 {
                    let other = (owner + 1) % k;
                    assert_ne!(bucket_walk(&vals[other], bucket, &path), root, "⛔ LIE: another shard's value walked at bucket {bucket}");
                }
            }
            if k > 1 {
                let mut moved = vals.clone();
                moved[k - 1][0] += Fa4::ONE;
                assert_ne!(bucket_root(&moved), Some(root), "⛔ a moved value kept the root");
                assert_ne!(combine_tags(&vals), combine_tags(&moved), "⛔ a moved tag digest kept the combined digest");
            }
        }
        assert!(bucket_root(&[lanes(1), lanes(2), lanes(3)]).is_none(), "⛔ three shards combined");
    }

    /// ⭐ T1 PIN — THE TAIL REACHES THE UNFOLDED WINDOW: a record's note walks to R* on the left, a window block's output on the right, both
    /// with one walk of `TAIL_STAR_DEPTH` levels; the window root is the SET's (any order); an output the applied window makes dead no
    /// longer walks to the applied R*; a walk claiming the other half (the index bit flipped) does not reach R*.
    #[test]
    fn t1_the_tail_reaches_the_unfolded_window_and_a_lost_output_does_not() {
        let lane = |x: u32| -> Lanes { core::array::from_fn(|l| Fa4::from_u32(x * 17 + l as u32)) };
        let records: Vec<Vec<Lanes>> = (0..3u32).map(|r| (0..4u32).map(|p| lane(100 * r + p)).collect()).collect();
        let roots: Vec<Lanes> = records.iter().map(|l| leaves_root(l).expect("a root")).collect();
        let r = window_root(&roots).expect("R");
        let blocks: Vec<([u8; 32], Vec<Lanes>)> = (0..3u8).map(|b| ([b * 30 + 1; 32], (0..5u32).map(|p| lane(5_000 + 100 * u32::from(b) + p)).collect())).collect();
        let rows: Vec<([u8; 32], Lanes)> = blocks.iter().map(|(id, o)| (*id, block_outputs_root(o, &|_| false).expect("a root"))).collect();
        let w = block_window_root(&rows).expect("W");
        let mut rev = rows.clone();
        rev.reverse();
        assert_eq!(block_window_root(&rev), Some(w), "⛔ the window root depends on arrival order");
        let star = tail_root_star(&r, &w);
        let (ri, rp) = tail_star_path_record(&records, 1, 2, &w).expect("a record walk");
        assert_eq!(rp.len(), TAIL_STAR_DEPTH);
        assert_eq!(walk_root(&records[1][2], ri, &rp), star, "a record's note walks to R*");
        let (id, outs) = &blocks[2];
        let (bi, bp) = tail_star_path_block(&rows, id, outs, 3, &r).expect("a block walk");
        assert_eq!(bp.len(), TAIL_STAR_DEPTH);
        assert_eq!(walk_root(&outs[3], bi, &bp), star, "a window block's output walks to R*");
        assert_ne!(walk_root(&outs[3], bi ^ (1 << TAIL_DEPTH), &bp), star, "⛔ a walk claiming the record half reached R*");
        // the applied window: the output's payment lost
        let lost = outs[3];
        let applied: Vec<([u8; 32], Lanes)> = blocks.iter().map(|(bid, o)| (*bid, block_outputs_root(o, &|x| bid == id && *x == lost).expect("a root"))).collect();
        let w_applied = block_window_root(&applied).expect("W applied");
        assert_ne!(w_applied, w, "⛔ a lost output left the applied window unchanged");
        assert_ne!(walk_root(&lost, bi, &bp), tail_root_star(&r, &w_applied), "⛔ a lost output walked to the applied R*");
        assert!(block_window_root(&[rows[0], rows[0]]).is_none(), "⛔ a window holding one id twice built");
    }
}

#[cfg(test)]
mod af213_outputs_root_tests {
    //! ⛔ A-F213 (lane eco, 2026-12-06): a window block's outputs root, remembered per exact leaf list, is the leaves root of those
    //! leaves, and an output that dies is a new key (never the root from when it was alive).
    use super::*;

    #[test]
    fn a_window_blocks_outputs_root_is_its_leaves_root_and_a_dead_output_is_a_new_key() {
        let outs: Vec<Lanes> = (0..5u32).map(|i| core::array::from_fn(|j| Fa4::from_u32(100 * i + j as u32 + 1))).collect();
        let none = |_: &Lanes| false;
        let want = leaves_root(&outs).expect("CALIBRATION: five leaves build a root");
        assert_eq!(block_outputs_root(&outs, &none), Some(want), "⛔ the outputs root is not the leaves root");
        assert_eq!(block_outputs_root(&outs, &none), Some(want), "⛔ A-F213: the remembered root differs from the laid one");
        let d = outs[2];
        let dead = move |l: &Lanes| *l == d;
        let mut mapped = outs.clone();
        mapped[2] = filler_tag((1 << 42) + 2);
        let want_dead = leaves_root(&mapped).expect("CALIBRATION: the mapped leaves build a root");
        assert_ne!(want_dead, want, "CALIBRATION: a dead output changes the root");
        assert_eq!(block_outputs_root(&outs, &dead), Some(want_dead), "⛔ A-F213: an output that died was served the root from when it was alive");
        assert_eq!(block_outputs_root(&outs, &none), Some(want), "⛔ the live root was lost when a dead one was remembered");
    }
}
