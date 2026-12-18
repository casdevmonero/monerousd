// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol. It is NOT part of the Monero Project. Licensed under the Apache
// License, Version 2.0; see the LICENSE and NOTICE files at the repository root.
//! ⭐ SOLSTICE V1-b — THE OPEN EPOCH'S TAGS AS AN INDEXED MERKLE TREE (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md §5 V1-b).
//!
//! BORROWED: Aztec's indexed Merkle tree (the nullifier tree). A leaf is `(value, next value, next index)`; the leaves form a
//! linked list in the order `(key, lanes)` (sorted_span.rs's order, V1-a's limbs) from the low sentinel (leaf 0) whose
//! successor starts as the high sentinel. A value is ABSENT when a leaf `L` with `L.value < v < L.next_value` walks to the
//! root; INSERTING it updates `L` to point at it (one walk, old and new leaf on the same siblings) and writes
//! `(v, L.next_value, L.next_index)` at the next free index, which walks to the updated root as an EMPTY leaf first (zero
//! lanes) and then as the new leaf, on one set of siblings. A value is a MEMBER when a leaf holding it walks to the root.
//!
//! WHY (V1-b): today the fold judges a spend's epoch tag against `canon_recent`, the window of tags every node holds
//! (canon_chain.rs:900 `spent_after`). With this tree the record proof states `(I_before, n_before) → (I_after, n_after)`, every
//! winner inserted in canonical order and every loser a member, so a node holds the root and the count — 40 bytes — and no tag.
//! SOUND: each walk's last level is CHECKED against the root it names and its index left over is forced to zero (a real
//! position below 2^18); the order is strict on 20 range-checked limbs (span_build_ssa `assert_lt`), so a value equal to a
//! leaf's is not absent; an insertion's low leaf and new slot share no freedom (the new slot must read EMPTY under the root
//! after the low leaf's update, so a slot already written cannot be overwritten, and the index is the state's own count).
//! SCALE: a constant per operation — three walks of [`IMT_DEPTH`] compressions, two leaf hashes (three permutations each), two
//! strict orders; the tree is the EPOCH's (≤ 2^18 values, reset at the close); nothing grows with height, nodes or the set.
//! AI RESISTANT: (a) — a proof every node checks; a lying prover meets a failed constraint.

use std::collections::BTreeMap;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use usdm_decider::hiding_decider::Fa4;

use crate::absence_ssa::{base, Lanes};
use crate::sorted_span::{high_sentinel, key, low_sentinel, EPOCH_DEPTH};
use crate::span_build_ssa::{assert_lt, limbs};
use crate::ssa::{comp_native, Addr, Builder, Ext, RATE, ZERO};
use crate::tree_ssa::{sponge_addrs, sponge_words};

/// The tree's depth: the epoch's (2^18 values, `sorted_span::EPOCH_DEPTH`).
pub const IMT_DEPTH: usize = EPOCH_DEPTH;
/// The leaf hash's domain word.
const IMT_DOMAIN: u32 = 0x494D_5431;

/// One leaf of the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ImtLeaf {
    pub value: Lanes,
    pub next_value: Lanes,
    pub next_index: u64,
}

/// The order of the tree's list: `(key, lanes)`, sorted_span.rs's order.
#[must_use]
pub fn ord(v: &Lanes) -> (u128, [u32; RATE]) {
    (key(v), core::array::from_fn(|i| v[i].as_canonical_u32()))
}

/// A leaf's hash: `sponge(value ‖ next value ‖ [next index, domain, 0…])`.
#[must_use]
pub fn leaf_hash(l: &ImtLeaf) -> Lanes {
    let mut w = [Fa4::ZERO; 3 * RATE];
    w[..RATE].copy_from_slice(&l.value);
    w[RATE..2 * RATE].copy_from_slice(&l.next_value);
    w[2 * RATE] = Fa4::from_u64(l.next_index);
    w[2 * RATE + 1] = Fa4::from_u32(IMT_DOMAIN);
    sponge_words(&w)
}

/// What proves an insertion: the low leaf before it, its index and siblings (before), and the new slot's siblings (after the
/// low leaf's update).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsertWitness {
    pub low_index: u64,
    pub low: ImtLeaf,
    pub low_path: Vec<Lanes>,
    pub new_path: Vec<Lanes>,
}

/// ⭐ SOLSTICE SC6a (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md A-F132) — what proves an ABSENCE: the low leaf strictly around the
/// value (`low.value < v < low.next_value`), its index and siblings — the low-leaf half of an insertion's witness. The tree's list
/// is sorted because every insertion into it was proven (`emit_insert`, the span fold), so a bracketing leaf under the root means
/// no leaf holds `v`: the carrier's epoch absence against the close's root `I_end`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AbsentWitness {
    pub low_index: u64,
    pub low: ImtLeaf,
    pub low_path: Vec<Lanes>,
}

/// What proves a membership: the leaf holding the value, its index and siblings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberWitness {
    pub index: u64,
    pub leaf: ImtLeaf,
    pub path: Vec<Lanes>,
}

/// ⭐ SPARSE-LEVELS (lane speed5-tests, 2026-12-11) — the tree's levels, SPARSE: every node not written since the empty tree is
/// its level's empty digest (`zeros[d]`, the same digest the dense array was filled with), and only written nodes are kept. Same
/// nodes, same paths, same root as the dense array (`tests::sparse_levels_lay_the_dense_trees_roots_and_paths`). A node written
/// back to its empty digest is dropped, so a cleared slot holds nothing. MEASURED why (`sample` of the ecosystem run on
/// 98ee21d8f): the span fold clones the empty block-local set at each of a span's 32 blocks, and the dense 2^19-digest array
/// (16 MB) made that 512 MB copied and freed a span (560 + 216 samples, the largest cost of `fold_span_why` after the inserts).
/// SCALE: the nodes on the paths of the values held (at most `IMT_DEPTH + 1` a value), never more than the dense array's 2^19.
#[derive(Clone, Debug)]
struct Levels {
    #[cfg(test)]
    lifts: usize,
    zeros: Vec<Lanes>,
    nodes: Vec<std::collections::HashMap<usize, Lanes>>,
}

impl Levels {
    fn empty() -> Self {
        let mut zeros = Vec::with_capacity(IMT_DEPTH + 1);
        let mut fill = [Fa4::ZERO; RATE];
        for _ in 0..=IMT_DEPTH {
            zeros.push(fill);
            fill = comp_native(&fill, &fill);
        }
        Self {
            #[cfg(test)]
            lifts: 0,
            zeros,
            nodes: vec![std::collections::HashMap::new(); IMT_DEPTH + 1],
        }
    }

    fn get(&self, d: usize, i: usize) -> Lanes {
        self.nodes[d].get(&i).copied().unwrap_or(self.zeros[d])
    }

    fn put(&mut self, d: usize, i: usize, v: Lanes) {
        if v == self.zeros[d] {
            self.nodes[d].remove(&i);
        } else {
            self.nodes[d].insert(i, v);
        }
    }

    /// Rehash the parent of `(d, 2p)` and `(d, 2p + 1)`.
    fn lift(&mut self, d: usize, p: usize) {
        #[cfg(test)]
        {
            self.lifts += 1;
        }
        let up = comp_native(&self.get(d, 2 * p), &self.get(d, 2 * p + 1));
        self.put(d + 1, p, up);
    }
}

/// The tree natively (the prover's). Its levels are SPARSE ([`Levels`]): the nodes of the values held, the EPOCH's tree.
#[derive(Clone, Debug)]
pub struct EpochImt {
    leaves: Vec<ImtLeaf>,
    levels: Levels,
    by_value: BTreeMap<(u128, [u32; RATE]), u64>,
}

impl Default for EpochImt {
    fn default() -> Self {
        Self::new()
    }
}

impl EpochImt {
    /// The empty epoch's tree: leaf 0 is the low sentinel pointing at the high one, SEEDED with the dummy's two tags (below).
    #[must_use]
    pub fn new() -> Self {
        let mut t = Self::unseeded();
        // ⭐⭐ SOLSTICE SC9 — every epoch tree is SEEDED with the dummy payment's two tags (`tree_ssa::dummy_tags`), so a dummy (the
        // padding that hides a block's real payment count) conflicts at its first tag and loses by the fold's first-wins rule, on
        // every node, in every span proof, in every wallet's absence proof alike (one constructor). A real payment's tags are fresh.
        if let Some(seed) = crate::tree_ssa::dummy_tags() {
            for v in seed {
                let _ = t.insert(v);
            }
        }
        t
    }

    /// ⛔ A-F192 (lane eco, 2026-12-08) — the tree with the sentinels ONLY: a span's BLOCK-LOCAL set (`span_fold_ssa`, "empty at
    /// every block"). MEASURED: built with [`Self::new`], the block set held the dummy's seeded tags, so a padded part's first dummy —
    /// fresh, in no earlier item — could not insert, and every span ended "a payment's fresh tag was already in the block set".
    /// Never an epoch tree: those are [`Self::new`], seeded.
    #[must_use]
    pub fn unseeded() -> Self {
        let mut t = Self { leaves: Vec::new(), levels: Levels::empty(), by_value: BTreeMap::new() };
        let first = ImtLeaf { value: low_sentinel(), next_value: high_sentinel(), next_index: 0 };
        t.set(0, first);
        t.leaves.push(first);
        t.by_value.insert(ord(&first.value), 0);
        t
    }

    fn set(&mut self, i: u64, l: ImtLeaf) {
        self.set_through(i, l, IMT_DEPTH);
    }

    /// Rehash through the requested level. Insertion completes any shared ancestors
    /// on the new leaf's walk before the tree is visible to another reader.
    fn set_through(&mut self, i: u64, l: ImtLeaf, level: usize) {
        let mut at = i as usize;
        self.levels.put(0, at, leaf_hash(&l));
        for d in 0..level {
            let p = at >> 1;
            self.levels.lift(d, p);
            at = p;
        }
    }

    fn path(&self, i: u64) -> Vec<Lanes> {
        let mut at = i as usize;
        (0..IMT_DEPTH)
            .map(|d| {
                let s = self.levels.get(d, at ^ 1);
                at >>= 1;
                s
            })
            .collect()
    }

    /// The root.
    #[must_use]
    pub fn root(&self) -> Lanes {
        self.levels.get(IMT_DEPTH, 0)
    }

    /// The next free index (the values held, the low sentinel counted).
    #[must_use]
    pub fn count(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// Insert `v`; `None` when it is held already, is not strictly between the sentinels, or the tree is full.
    pub fn insert(&mut self, v: &Lanes) -> Option<InsertWitness> {
        let k = ord(v);
        if self.by_value.contains_key(&k) || k >= ord(&high_sentinel()) || self.leaves.len() >= 1 << IMT_DEPTH {
            return None;
        }
        let (_, &li) = self.by_value.range(..k).next_back()?;
        let low = self.leaves[li as usize];
        let low_path = self.path(li);
        let n = self.count();
        // The only sibling of n changed by updating li is at their highest differing bit.
        // Above it both leaves share a parent. The second set rebuilds those parents once.
        // The position check precedes mutation. Undo and restart retain the same full paths.
        let sibling_level = (li ^ n).checked_ilog2()? as usize;
        let updated = ImtLeaf { value: low.value, next_value: *v, next_index: n };
        self.leaves[li as usize] = updated;
        self.set_through(li, updated, sibling_level);
        let new_path = self.path(n);
        let fresh = ImtLeaf { value: *v, next_value: low.next_value, next_index: low.next_index };
        self.leaves.push(fresh);
        self.set(n, fresh);
        self.by_value.insert(k, n);
        Some(InsertWitness { low_index: li, low, low_path, new_path })
    }

    /// ⭐ BULK-IMT (lane speed5-tests, 2026-12-09) — insert every value of `vs` in order, exactly as [`Self::insert`] one by one
    /// would leave the tree (same leaves, same indexes, same levels, same root), at about two hashes a value instead of
    /// 2 × (1 + `IMT_DEPTH`) = 38. All or nothing: `None`, and the tree untouched, when any value is held already, repeats within
    /// `vs`, is not strictly between the sentinels, or would overflow the tree — every case where one of the one-by-one inserts
    /// would refuse. WHY IT IS THE SAME TREE: an insert gives value `vs[i]` index `count + i` and splices it into the sorted list,
    /// so after all of them every leaf points at its successor in sort order (the largest at the high sentinel, index 0) whatever
    /// the order; each level is a pure function of the leaves (an unwritten slot stays the zero fill). So the leaves are written
    /// once and the levels recomputed once over the written range.
    /// MEASURED why: one epoch is 512 records × 256 tags = 131,072 inserts (≈ 5 M hashes); the dummy payment's statement builds
    /// one (`tree_ssa::dummy_parts` → `epoch_chain::step_g`), and a node's first fold paid it under the runtime lock: 7,673 ms of
    /// `[fold-step-slow]` spine in the cash-out quick proof (sampled 2,828 of 3,143 main-thread samples in `epoch_tree`).
    /// SCALE: O(n log n) to sort, ≈ 2n + `IMT_DEPTH` hashes; memory as [`Self::insert`].
    pub fn insert_all(&mut self, vs: &[Lanes]) -> Option<()> {
        if vs.is_empty() {
            return Some(());
        }
        let n0 = self.leaves.len();
        if n0 + vs.len() > 1 << IMT_DEPTH {
            return None;
        }
        let high = ord(&high_sentinel());
        let mut fresh: Vec<((u128, [u32; RATE]), u64)> = Vec::with_capacity(vs.len());
        for (i, v) in vs.iter().enumerate() {
            let k = ord(v);
            if k >= high || self.by_value.contains_key(&k) || self.by_value.range(..k).next_back().is_none() {
                return None;
            }
            fresh.push((k, (n0 + i) as u64));
        }
        fresh.sort_unstable();
        if fresh.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
        }
        // validated: write the leaves (values at their insertion indexes), then relink the whole list in sort order
        self.leaves.extend(vs.iter().map(|v| ImtLeaf { value: *v, next_value: high_sentinel(), next_index: 0 }));
        for (k, i) in &fresh {
            self.by_value.insert(*k, *i);
        }
        let order: Vec<u64> = self.by_value.values().copied().collect();
        let mut touched: Vec<u64> = Vec::new();
        for (j, &i) in order.iter().enumerate() {
            let (nv, ni) = match order.get(j + 1) {
                Some(&next) => (self.leaves[next as usize].value, next),
                None => (high_sentinel(), 0),
            };
            let l = &mut self.leaves[i as usize];
            if l.next_value != nv || l.next_index != ni || i as usize >= n0 {
                l.next_value = nv;
                l.next_index = ni;
                touched.push(i);
            }
        }
        // the levels: rehash each touched leaf, then every parent above one, level by level, each once
        let mut at: Vec<usize> = touched.iter().map(|&i| i as usize).collect();
        for &i in &at {
            let h = leaf_hash(&self.leaves[i]);
            self.levels.put(0, i, h);
        }
        for d in 0..IMT_DEPTH {
            at = at.into_iter().map(|i| i >> 1).collect();
            at.sort_unstable();
            at.dedup();
            for &p in &at {
                self.levels.lift(d, p);
            }
        }
        Some(())
    }

    /// The witness of inserting `v` WITHOUT keeping it (a fold slot that inserts nothing lays its insertion on a filler and
    /// multiplies the result away, so the program's shape never follows the witness): insert, then restore the low leaf and
    /// clear the new slot. `None` exactly when [`Self::insert`] would refuse.
    pub fn insert_witness_only(&mut self, v: &Lanes) -> Option<InsertWitness> {
        let w = self.insert(v)?;
        let n = self.count() - 1;
        self.by_value.remove(&ord(v));
        let _gone = self.leaves.pop();
        self.leaves[w.low_index as usize] = w.low;
        self.set(w.low_index, w.low);
        self.clear(n);
        Some(w)
    }

    fn clear(&mut self, i: u64) {
        let mut at = i as usize;
        self.levels.put(0, at, [Fa4::ZERO; RATE]);
        for d in 0..IMT_DEPTH {
            let p = at >> 1;
            self.levels.lift(d, p);
            at = p;
        }
    }

    /// ⭐ SC6a — the absence witness of `v`: `None` when it is held or not strictly between the sentinels.
    #[must_use]
    pub fn absent(&self, v: &Lanes) -> Option<AbsentWitness> {
        let k = ord(v);
        if self.by_value.contains_key(&k) || k >= ord(&high_sentinel()) {
            return None;
        }
        let (_, &li) = self.by_value.range(..k).next_back()?;
        Some(AbsentWitness { low_index: li, low: self.leaves[li as usize], low_path: self.path(li) })
    }

    /// ⭐ SC6b (B4 layer 7 in the indexed tree's form) — the RUN a bucket keeper keeps for the sort keys `[lo, hi)`: every leaf whose
    /// value's key lies in it and the leaf before (the list's predecessor of `lo`), each with its index and path under this root.
    /// Any key of the range that is not a value lies strictly between one of them and its successor, so the note's owner proves
    /// its absence by [`absent_from_run`] and the keeper never learns which key. SCALE: (m + 1) leaves × one `IMT_DEPTH` path,
    /// m ≈ 16 tags a bucket an epoch (constant by the cover): ≈ 10 KB an epoch a covered note.
    #[must_use]
    pub fn run_spanning(&self, lo: u128, hi: u128) -> Vec<AbsentWitness> {
        let start = (lo, [0u32; RATE]);
        let mut ixs: Vec<u64> = self.by_value.range(..start).next_back().map(|(_, &i)| i).into_iter().collect();
        ixs.extend(self.by_value.range(start..(hi, [0u32; RATE])).map(|(_, &i)| i));
        ixs.into_iter().map(|i| AbsentWitness { low_index: i, low: self.leaves[i as usize], low_path: self.path(i) }).collect()
    }

    /// The membership witness of `v`, when held.
    #[must_use]
    pub fn member(&self, v: &Lanes) -> Option<MemberWitness> {
        let &i = self.by_value.get(&ord(v))?;
        Some(MemberWitness { index: i, leaf: self.leaves[i as usize], path: self.path(i) })
    }
}

/// Recompute a root from a leaf digest at `pos` and its siblings.
fn root_from(leaf: &Lanes, pos: u64, path: &[Lanes]) -> Lanes {
    let mut cur = *leaf;
    let mut i = pos;
    for s in path {
        cur = if i & 1 == 1 { comp_native(s, &cur) } else { comp_native(&cur, s) };
        i >>= 1;
    }
    cur
}

/// The native check of an insertion from `(root, n)`: the new `(root, n + 1)`, or `None` when it does not hold.
#[must_use]
pub fn verify_insert(root: &Lanes, n: u64, v: &Lanes, w: &InsertWitness) -> Option<(Lanes, u64)> {
    let ok = w.low_path.len() == IMT_DEPTH
        && w.new_path.len() == IMT_DEPTH
        && w.low_index < 1 << IMT_DEPTH
        && n < 1 << IMT_DEPTH
        && ord(&w.low.value) < ord(v)
        && ord(v) < ord(&w.low.next_value)
        && root_from(&leaf_hash(&w.low), w.low_index, &w.low_path) == *root;
    if !ok {
        return None;
    }
    let updated = ImtLeaf { value: w.low.value, next_value: *v, next_index: n };
    let r1 = root_from(&leaf_hash(&updated), w.low_index, &w.low_path);
    if root_from(&[Fa4::ZERO; RATE], n, &w.new_path) != r1 {
        return None;
    }
    let fresh = ImtLeaf { value: *v, next_value: w.low.next_value, next_index: w.low.next_index };
    Some((root_from(&leaf_hash(&fresh), n, &w.new_path), n + 1))
}

/// ⭐ SC6a — the native check of an absence: the low leaf walks to `root` and brackets `v` strictly.
#[must_use]
pub fn verify_absent(root: &Lanes, v: &Lanes, w: &AbsentWitness) -> bool {
    w.low_path.len() == IMT_DEPTH
        && w.low_index < 1 << IMT_DEPTH
        && ord(&w.low.value) < ord(v)
        && ord(v) < ord(&w.low.next_value)
        && root_from(&leaf_hash(&w.low), w.low_index, &w.low_path) == *root
}

/// ⭐ SC6b — the leaf of a keeper's run that brackets `v` (`low.value < v < low.next_value`), if any.
#[must_use]
pub fn absent_from_run(run: &[AbsentWitness], v: &Lanes) -> Option<AbsentWitness> {
    let k = ord(v);
    run.iter().find(|w| ord(&w.low.value) < k && k < ord(&w.low.next_value)).cloned()
}

/// ⭐ SC6b — an absence witness that proves nothing, of the right shape (a slot with no honest step lays it and fails closed).
#[must_use]
pub fn blank_absent() -> AbsentWitness {
    let z = [Fa4::ZERO; RATE];
    AbsentWitness { low_index: 0, low: ImtLeaf { value: z, next_value: z, next_index: 0 }, low_path: vec![z; IMT_DEPTH] }
}

// ── in circuit ────────────────────────────────────────────────────────────────────────────────────────────────────────────

fn arr(v: &[Addr]) -> [Addr; RATE] {
    v[..RATE].try_into().expect("eight lanes")
}

fn emit_leaf_hash(b: &mut Builder, value: &[Addr; RATE], next: &[Addr; RATE], next_index: Addr, dom: Addr) -> [Addr; RATE] {
    let mut w: Vec<Addr> = value.iter().chain(next).copied().collect();
    w.push(next_index);
    w.push(dom);
    w.resize(3 * RATE, ZERO);
    sponge_addrs(b, &w)
}

/// A walk from `leaf` at `pos` over `sibs`; with `check`, the last level is CHECKED against it. The index left over is forced
/// to zero (a position below 2^IMT_DEPTH).
fn walk(b: &mut Builder, leaf: [Addr; RATE], pos: Addr, sibs: &[[Addr; RATE]], check: Option<[Addr; RATE]>) -> [Addr; RATE] {
    let (mut cur, mut ix) = (leaf, pos);
    for (lvl, s) in sibs.iter().enumerate() {
        let last = if lvl + 1 == sibs.len() { check } else { None };
        let (n, i2, _) = b.comp(cur, *s, ix, crate::ssa::ONE, Fa4::ONE, last);
        cur = n;
        ix = i2;
    }
    b.assert_eq(base(ix), Ext::ZERO);
    cur
}

fn load_path(b: &mut Builder, p: &[Lanes]) -> Vec<[Addr; RATE]> {
    let mut fixed = p.to_vec();
    if fixed.len() != IMT_DEPTH {
        if b.mismatch.is_none() {
            b.mismatch = Some(format!("an indexed-tree path of {} levels laid at {IMT_DEPTH}", p.len()));
        }
        fixed = vec![[Fa4::ZERO; RATE]; IMT_DEPTH];
    }
    fixed.iter().map(|s| arr(&b.load(s))).collect()
}

/// The constants an indexed-tree program shares: `2^24` (the limb split) and the leaf domain.
#[derive(Clone, Copy, Debug)]
pub struct ImtConsts {
    pub k24: Addr,
    pub dom: Addr,
}

/// Lay the shared constants once a program.
pub fn imt_consts(b: &mut Builder) -> ImtConsts {
    ImtConsts { k24: b.konst(Fa4::from_u32(1 << 24)), dom: b.konst(Fa4::from_u32(IMT_DOMAIN)) }
}

/// ⭐ V1-b — EMIT ONE INSERTION of `v` into the tree at `(root, n)`; returns `(root', n + 1)`. A witness that does not hold
/// records a failed constraint (the program then proves nothing).
pub fn emit_insert(b: &mut Builder, k: ImtConsts, root: [Addr; RATE], n: Addr, v: &[Addr; RATE], w: &InsertWitness) -> ([Addr; RATE], Addr) {
    let lv = arr(&b.load(&w.low.value));
    let ln = arr(&b.load(&w.low.next_value));
    let li = b.load(&[Fa4::from_u64(w.low.next_index), Fa4::from_u64(w.low_index)]);
    let (low_next_index, low_index) = (li[0], li[1]);
    let low_sibs = load_path(b, &w.low_path);
    let new_sibs = load_path(b, &w.new_path);
    // the low leaf is in the tree, and strictly below v, v strictly below its successor
    let h_low = emit_leaf_hash(b, &lv, &ln, low_next_index, k.dom);
    walk(b, h_low, low_index, &low_sibs, Some(root));
    let (a, x, c) = (limbs(b, &lv, k.k24), limbs(b, v, k.k24), limbs(b, &ln, k.k24));
    assert_lt(b, &a, &x);
    assert_lt(b, &x, &c);
    // the low leaf now points at v (index n): the same siblings give the root after its update
    let h_upd = emit_leaf_hash(b, &lv, v, n, k.dom);
    let r1 = walk(b, h_upd, low_index, &low_sibs, None);
    // slot n is EMPTY under r1, and the new leaf takes it on the same siblings
    walk(b, [ZERO; RATE], n, &new_sibs, Some(r1));
    let h_new = emit_leaf_hash(b, v, &ln, low_next_index, k.dom);
    let r2 = walk(b, h_new, n, &new_sibs, None);
    let n2 = b.add(base(n), Ext::ONE);
    (r2, n2.0[0])
}

/// ⭐ SC6a — EMIT ONE ABSENCE of `v` from the tree at `root`: the low leaf walks to it and brackets `v` strictly (`emit_insert`'s first
/// half, the same limbs and strict order). A witness that does not hold records a failed constraint.
pub fn emit_absent(b: &mut Builder, k: ImtConsts, root: [Addr; RATE], v: &[Addr; RATE], w: &AbsentWitness) {
    let lv = arr(&b.load(&w.low.value));
    let ln = arr(&b.load(&w.low.next_value));
    let li = b.load(&[Fa4::from_u64(w.low.next_index), Fa4::from_u64(w.low_index)]);
    let low_sibs = load_path(b, &w.low_path);
    let h_low = emit_leaf_hash(b, &lv, &ln, li[0], k.dom);
    walk(b, h_low, li[1], &low_sibs, Some(root));
    let (a, x, c) = (limbs(b, &lv, k.k24), limbs(b, v, k.k24), limbs(b, &ln, k.k24));
    assert_lt(b, &a, &x);
    assert_lt(b, &x, &c);
}

/// ⭐ V1-b — EMIT ONE MEMBERSHIP: a leaf holding `v` walks to `root`.
pub fn emit_member(b: &mut Builder, k: ImtConsts, root: [Addr; RATE], v: &[Addr; RATE], w: &MemberWitness) {
    let lv = arr(&b.load(&w.leaf.value));
    for l in 0..RATE {
        b.assert_eq(base(lv[l]), base(v[l]));
    }
    let ln = arr(&b.load(&w.leaf.next_value));
    let ia = b.load(&[Fa4::from_u64(w.leaf.next_index), Fa4::from_u64(w.index)]);
    let sibs = load_path(b, &w.path);
    let h = emit_leaf_hash(b, &lv, &ln, ia[0], k.dom);
    walk(b, h, ia[1], &sibs, Some(root));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lanes(i: u64) -> Lanes {
        // splitmix64: a deterministic spread of test values over the field (a fixture only, never a protocol value)
        let mix = |mut z: u64| {
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        core::array::from_fn(|j| Fa4::from_u32((mix(i.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(j as u64 + 1)) as u32) % 0x7F00_0001))
    }

    #[test]
    fn fixed_leaf_buffer_preserves_the_original_word_sequence() {
        for index in [0, 1, (1 << IMT_DEPTH) - 1, u64::MAX] {
            let l = ImtLeaf { value: lanes(index), next_value: lanes(!index), next_index: index };
            let mut words: Vec<_> = l.value.iter().chain(&l.next_value).copied().collect();
            words.push(Fa4::from_u64(index));
            words.push(Fa4::from_u32(IMT_DOMAIN));
            words.resize(3 * RATE, Fa4::ZERO);
            assert_eq!(leaf_hash(&l), sponge_words(&words));
        }
    }

    #[test]
    fn every_split_level_preserves_the_intermediate_siblings() {
        // Place two leaves at opposite sides of each split without filling 2^18 slots.
        for depth in 0..IMT_DEPTH {
            let next = 1u64 << depth;
            let mut short = EpochImt::unseeded();
            let mut full = short.clone();
            let leaf = ImtLeaf { value: low_sentinel(), next_value: lanes(next), next_index: next };
            full.set(0, leaf);
            short.set_through(0, leaf, depth);
            assert_eq!(short.path(next), full.path(next));
            let fresh = ImtLeaf { value: leaf.next_value, next_value: high_sentinel(), next_index: 0 };
            short.set(next, fresh);
            full.set(next, fresh);
            assert_eq!(short.levels.nodes, full.levels.nodes);
        }
    }

    /// Two complete updates are the reference. For every append check the entire witness,
    /// including the intermediate root implicit in the new slot's path.
    #[test]
    fn merges_paths_once() {
        let mut tree = EpochImt::unseeded();
        let before = tree.levels.lifts;
        let mut expected = 0;
        for i in 1..=1025 {
            let v = lanes(i);
            let old = tree.root();
            let n = tree.count();
            let absent = tree.absent(&v).expect("distinct test tag");
            let mut reference = tree.clone();
            let low = absent.low;
            reference.set(absent.low_index, ImtLeaf { value: low.value, next_value: v, next_index: n });
            let full_path = reference.path(n);
            reference.set(n, ImtLeaf { value: v, next_value: low.next_value, next_index: low.next_index });
            let witness = tree.insert(&v).expect("the test tag inserts");
            assert_eq!(witness.low_index, absent.low_index);
            assert_eq!(witness.low, low);
            assert_eq!(witness.low_path, absent.low_path);
            assert_eq!(witness.new_path, full_path);
            assert_eq!(tree.root(), reference.root());
            assert_eq!(verify_insert(&old, n, &v, &witness), Some((tree.root(), n + 1)));
            for depth in 1..=IMT_DEPTH {
                expected += 1 + usize::from((witness.low_index >> depth) != (n >> depth));
            }
            if n.is_power_of_two() {
                let mut bad = witness.clone();
                bad.new_path[0][0] += Fa4::ONE;
                assert!(verify_insert(&old, n, &v, &bad).is_none());
                assert!(tree.insert(&v).is_none());
                let root = tree.root();
                let mut scratch = tree.clone();
                scratch.insert_witness_only(&lanes(i + 2000)).expect("fresh witness");
                assert_eq!(scratch.root(), root);
                assert_eq!(scratch.levels.nodes, tree.levels.nodes);
            }
        }
        let actual = tree.levels.lifts - before;
        eprintln!("1025 inserts used {actual} parent compressions for {expected} distinct parents");
        assert_eq!(actual, expected, "recompute each affected parent once");
    }

    /// The DENSE tree's root over `leaves` (the array layout `EpochImt` kept before SPARSE-LEVELS: every slot of level 0 a leaf's
    /// hash or zero, every parent the compression of its two children), built whole as the reference.
    fn dense_root(leaves: &[ImtLeaf]) -> Lanes {
        let mut level: Vec<Lanes> = vec![[Fa4::ZERO; RATE]; 1 << IMT_DEPTH];
        for (i, l) in leaves.iter().enumerate() {
            level[i] = leaf_hash(l);
        }
        for _ in 0..IMT_DEPTH {
            level = level.chunks(2).map(|p| comp_native(&p[0], &p[1])).collect();
        }
        level[0]
    }

    /// ⭐ SPARSE-LEVELS PIN — the sparse levels lay the dense array's tree: the empty set's and the seeded epoch tree's roots, the
    /// root after one-by-one inserts, after `insert_all`, after an `insert_witness_only` (the root it started from, and the low
    /// leaf's path a member witness carries checks against it), and a clone that diverges leaves its source untouched. RED before:
    /// a `Levels::get` that answered a written node with its empty digest moves every root here off the dense one.
    /// TWO-PARTY-REVIEWED: one data structure in one process, against its own former dense layout built in the test.
    #[test]
    fn sparse_levels_lay_the_dense_trees_roots_and_paths() {
        let empty = EpochImt::unseeded();
        assert_eq!(empty.root(), dense_root(&empty.leaves), "⛔ the empty block set's root is not the dense one");
        let seeded = EpochImt::new();
        assert_eq!(seeded.root(), dense_root(&seeded.leaves), "⛔ the seeded epoch tree's root is not the dense one");
        let vals: Vec<Lanes> = (1..=60).map(lanes).collect();
        let mut one = seeded.clone();
        for v in &vals {
            one.insert(v).expect("PRECONDITION: a fresh value inserts");
        }
        assert_eq!(one.root(), dense_root(&one.leaves), "⛔ one-by-one inserts left a root off the dense one");
        let mut bulk = seeded.clone();
        bulk.insert_all(&vals).expect("PRECONDITION: the batch inserts");
        assert_eq!(bulk.root(), one.root(), "⛔ insert_all left another root");
        assert_eq!(seeded.root(), dense_root(&seeded.leaves), "⛔ a clone's inserts moved its source");
        let before = one.root();
        one.insert_witness_only(&lanes(9_999)).expect("PRECONDITION: a fresh value witnesses");
        assert_eq!(one.root(), before, "⛔ a witness-only insert moved the root");
        let m = one.member(&vals[7]).expect("PRECONDITION: a held value has a member witness");
        let mut at = m.index as usize;
        let mut h = leaf_hash(&m.leaf);
        for s in &m.path {
            h = if at & 1 == 0 { comp_native(&h, s) } else { comp_native(s, &h) };
            at >>= 1;
        }
        assert_eq!(h, dense_root(&one.leaves), "⛔ a member path does not climb to the dense root");
    }

    /// ⭐ BULK-IMT — `insert_all` leaves exactly the tree the one-by-one inserts leave (root, count, every member and absence
    /// witness), on a seeded tree with values arriving out of sort order, and refuses, untouched, every batch one insert refuses.
    #[test]
    fn bulk_insert_is_the_one_by_one_tree_and_refuses_what_insert_refuses() {
        let vals: Vec<Lanes> = (1..=700).map(lanes).collect();
        let mut one = EpochImt::new();
        for v in &vals[..300] {
            one.insert(v).expect("a fresh value inserts");
        }
        let mut bulk = one.clone();
        for v in &vals[300..] {
            one.insert(v).expect("a fresh value inserts");
        }
        bulk.insert_all(&vals[300..]).expect("the same values insert in bulk");
        assert_eq!(bulk.root(), one.root(), "⛔ the bulk tree's root differs from the one-by-one tree's");
        assert_eq!(bulk.count(), one.count());
        assert_eq!(bulk.leaves, one.leaves, "⛔ a leaf differs");
        for v in vals.iter().step_by(37) {
            assert_eq!(bulk.member(v), one.member(v), "⛔ a member witness differs");
        }
        for i in 701..720 {
            assert_eq!(bulk.absent(&lanes(i)), one.absent(&lanes(i)), "⛔ an absence witness differs");
        }
        // from empty: the epoch build's own path
        let mut a = EpochImt::new();
        let mut b = EpochImt::new();
        for v in &vals {
            a.insert(v).expect("inserts");
        }
        b.insert_all(&vals).expect("inserts in bulk");
        assert_eq!(a.root(), b.root(), "⛔ from the seeded empty tree the roots differ");
        // refusals: a held value, a repeat inside the batch, the high sentinel — each leaves the tree untouched
        let before = b.root();
        for bad in [vec![lanes(900), vals[5]], vec![lanes(901), lanes(902), lanes(901)], vec![lanes(903), high_sentinel()]] {
            assert!(b.insert_all(&bad).is_none(), "⛔ a batch one insert refuses was taken");
            assert_eq!(b.root(), before, "⛔ a refused batch changed the tree");
            assert_eq!(b.count(), a.count());
        }
        assert!(b.insert_all(&[]).is_some() && b.root() == before, "an empty batch changes nothing");
    }

    /// ⭐ V1-b — the tree natively and in circuit: honest inserts chain the root and the count exactly as the native tree does,
    /// and a member proves; every lie fails — a value inserted twice (the double spend: no low leaf brackets it), a member
    /// claimed for a value never inserted, an insertion into a slot already written (a stale count), a low leaf from an older
    /// root.
    #[test]
    fn v1b_the_epoch_tree_inserts_and_refuses_a_second_insert_of_one_tag() {
        let mut t = EpochImt::new();
        let vals: Vec<Lanes> = (1..=40).map(lanes).collect();
        let mut b = Builder::new();
        let k = imt_consts(&mut b);
        let r0 = t.root();
        let mut root = arr(&b.load(&r0));
        let mut n = b.load(&[Fa4::from_u64(t.count())])[0];
        let mut old: Option<(Lanes, u64, InsertWitness, Lanes)> = None;
        for (i, v) in vals.iter().enumerate() {
            let (rb, nb) = (t.root(), t.count());
            let w = t.insert(v).expect("a fresh value inserts");
            assert_eq!(verify_insert(&rb, nb, v, &w), Some((t.root(), t.count())), "⛔ the native check is not the tree's step");
            let va = arr(&b.load(v));
            let (r2, n2) = emit_insert(&mut b, k, root, n, &va, &w);
            root = r2;
            n = n2;
            if i == 5 {
                old = Some((rb, nb, w, *v));
            }
        }
        assert!(b.mismatch.is_none(), "⛔ the honest inserts failed a constraint: {:?}", b.mismatch);
        let got: Lanes = core::array::from_fn(|l| b.val(root[l]));
        assert_eq!(got, t.root(), "⛔ the circuit's root is not the tree's");
        let m = t.member(&vals[17]).expect("held");
        let va = arr(&b.load(&vals[17]));
        emit_member(&mut b, k, root, &va, &m);
        assert!(b.mismatch.is_none(), "⛔ an honest member failed: {:?}", b.mismatch);

        // a second insert of a held value: the native tree refuses, and the low leaf of the value's FIRST insert (taken
        // before it) no longer walks to the root
        assert!(t.insert(&vals[3]).is_none(), "⛔ the tree took one value twice");
        let (rb, nb, w_old, v_old) = old.expect("kept");
        assert_eq!(v_old, vals[5]);
        assert!(verify_insert(&t.root(), t.count(), &v_old, &w_old).is_none(), "⛔ a stale low leaf re-inserted a held value");
        let mut b2 = Builder::new();
        let k2 = imt_consts(&mut b2);
        let root_a = arr(&b2.load(&t.root()));
        let n_a = b2.load(&[Fa4::from_u64(t.count())])[0];
        let va = arr(&b2.load(&v_old));
        let _ = emit_insert(&mut b2, k2, root_a, n_a, &va, &w_old);
        assert!(b2.mismatch.is_some(), "⛔ the circuit re-inserted a held value with a stale witness");
        // a member claimed for a value never inserted: the leaf it names holds another value
        let mut b3 = Builder::new();
        let k3 = imt_consts(&mut b3);
        let root_b = arr(&b3.load(&t.root()));
        let ghost = arr(&b3.load(&lanes(9_999)));
        emit_member(&mut b3, k3, root_b, &ghost, &m);
        assert!(b3.mismatch.is_some(), "⛔ a value never inserted proved a member");
        // an insertion at a written slot: the count rolled back by one
        let mut t2 = t.clone();
        let fresh = lanes(77_777);
        let (rf, nf) = (t2.root(), t2.count());
        let w = t2.insert(&fresh).expect("fresh");
        assert!(verify_insert(&rf, nf - 1, &fresh, &w).is_none(), "⛔ an insertion overwrote a written slot (native)");
        let mut b4 = Builder::new();
        let k4 = imt_consts(&mut b4);
        let root_c = arr(&b4.load(&rf));
        let n_c = b4.load(&[Fa4::from_u64(nf - 1)])[0];
        let va = arr(&b4.load(&fresh));
        let _ = emit_insert(&mut b4, k4, root_c, n_c, &va, &w);
        assert!(b4.mismatch.is_some(), "⛔ the circuit wrote over a held slot");
        let _ = (rb, nb);
    }

    /// ⭐ SC6a — ABSENCE natively and in circuit: a value never inserted has a bracketing low leaf that walks to the root and
    /// proves; every lie fails — a HELD value (no witness natively; a neighbour's bracket refused in circuit), a stale low leaf
    /// from an older root, a low leaf moved to another index. CALIBRATION: absence of every never-inserted probe.
    #[test]
    fn sc6a_the_epoch_tree_proves_a_value_absent_and_refuses_a_held_one() {
        let mut t = EpochImt::new();
        let vals: Vec<Lanes> = (1..=40).map(lanes).collect();
        let r_before = {
            for v in &vals[..20] {
                t.insert(v).expect("fresh");
            }
            t.root()
        };
        let probe = lanes(5_000);
        let stale = t.absent(&vals[30]).expect("not yet held");
        for v in &vals[20..] {
            t.insert(v).expect("fresh");
        }
        let root = t.root();
        let w = t.absent(&probe).expect("CALIBRATION: a never-inserted value has a bracket");
        assert!(verify_absent(&root, &probe, &w), "⛔ an honest absence failed natively");
        let mut b = Builder::new();
        let k = imt_consts(&mut b);
        let ra = arr(&b.load(&root));
        let va = arr(&b.load(&probe));
        emit_absent(&mut b, k, ra, &va, &w);
        assert!(b.mismatch.is_none(), "⛔ an honest absence failed a constraint: {:?}", b.mismatch);
        assert!(t.absent(&vals[30]).is_none(), "⛔ the native tree gave a held value an absence witness");
        assert!(!verify_absent(&root, &vals[30], &stale), "⛔ a stale bracket proved a held value absent (native)");
        let mut b2 = Builder::new();
        let k2 = imt_consts(&mut b2);
        let ra2 = arr(&b2.load(&root));
        let va2 = arr(&b2.load(&vals[30]));
        emit_absent(&mut b2, k2, ra2, &va2, &stale);
        assert!(b2.mismatch.is_some(), "⛔ LIE: the circuit proved a held value absent with a stale bracket");
        let mut moved = w.clone();
        moved.low_index ^= 1;
        assert!(!verify_absent(&root, &probe, &moved), "⛔ a low leaf moved to another index passed");
        let _ = r_before;
    }
}
