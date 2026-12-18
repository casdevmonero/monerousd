// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐ SOLSTICE V3 PIECE 1 — THE EPOCH TREE BY SHARD (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md §9.3). At 2,000 payments/s
//! every node folding every tag is 512 KB/s of tags into each node (8 tags a spend), above a node's 400 KB/s, so no node folds
//! them all. A tag's bucket is a function of the tag (`canon_chain::tag_bucket`: lane 0 = β·2^BUCKET_SHIFT), and first-wins
//! compares only EQUAL tags, so the fold splits by bucket with no dependency across buckets. A SHARD is a power-of-two range of
//! the 2^BUCKET_BITS buckets (the top `log_shards` bits of β); each shard is one `EpochImt` (≤ 16 MB, a constant), and the chain's
//! epoch root is the Merkle root over the shard roots. A node holds the shards it custodies (inserts, first-wins, witnesses) and
//! only the ROOT of every other shard (adopted from that shard's proven fold), so its memory is (held shards) × 16 MB + 32 B a shard.
//! BORROWED: Aztec's nullifier tree per shard; Ethereum's danksharding for who holds what.
//! SCALE (SAFE AT SCALE / UNBOUNDED NODES): per-node tag bytes fall as held / all shards; the shard count steps by powers of two per
//! epoch (the V3 width rule), so capacity grows with the nodes. O1-INFINITY-REVIEWED: every tree is the epoch's fixed 2^IMT_DEPTH
//! leaves, reset at each epoch; nothing grows with height.
//! AI RESISTANT: (a) — a shard's fold is proven (V1/V2's span-fold program over that shard's events), every node checks the
//! merged roots; first-wins inside a shard is the tree's own non-membership (a duplicate cannot insert).
//! cons: one more merge level a span (the shard roots' tree); a node that holds no shard of a tag cannot answer for it locally
//! (it reads the shard's custodians, as V5 does for rows).

use p3_field::PrimeField32;
use usdm_decider::hiding_decider::Fa4;

use crate::epoch_imt::{EpochImt, InsertWitness};
use crate::ssa::comp_native;

type Lanes = crate::absence_ssa::Lanes;

/// The buckets a tag falls in (`whir_rec_block::BUCKET_BITS`).
pub const BUCKET_BITS: u32 = usdm_decider::whir_rec_block::BUCKET_BITS;
/// Lane 0's shift before its bucket (`whir_rec_block::BUCKET_SHIFT`).
pub const BUCKET_SHIFT: u32 = usdm_decider::whir_rec_block::BUCKET_SHIFT;

/// The shard a tag falls in, for `log_shards` shards (the top bits of its bucket).
#[must_use]
pub fn shard_of(tag: &Lanes, log_shards: u32) -> usize {
    shard_of_lane0(u64::from(tag[0].as_canonical_u32()), log_shards)
}

/// ⭐ SOLSTICE V3 piece 1b — THE ONE SHARD RULE, from a tag's lane 0 (every reader: this tree, the node's `custodied_tags`):
/// the tag's SORT-KEY BUCKET `(lane0 >> BUCKET_SHIFT) mod 2^BUCKET_BITS` (`sorted_span::key` reads lane 0's low 24 bits, so this
/// is the range of the sorted tree the tag sits in), its top `log_shards` bits. A spend's tag in bucket form (`β·2^S`) gives
/// β; a tag outside it (the block's padding, `slot_ledger::cover_tag_native`) gives the bucket it already sorts into — so every
/// tag has an in-range shard and padding spreads over the shards as it spreads over the tree. MEASURED why (read 2026-11-23):
/// two spellings disagreed — this one read lane 0 unmasked (a padding tag's bucket up to 2^20, past the shard count), the
/// node's sent every non-bucket tag to shard 0 (one shard's custodians carrying a block's padding).
#[must_use]
pub fn shard_of_lane0(lane0: u64, log_shards: u32) -> usize {
    // ⭐⭐ U1 (docs/SOLSTICE-AGGREGATE-DEEP-AUDIT-20261124.md "U1"): the top `log_shards` bits of the tag's 24-bit KEY WORD (the sort
    // key's lane-0 word, `whir_rec_block::key_word_of`: the bucket on top, 11 refining opening bits below). At every
    // `log_shards ≤ 13` this is the bucket's top bits exactly as before; past 13 a bucket refines into up to 2^11 shards and a
    // note's tags still share one (its own opening). A tag outside key-word form (padding) gives the word it already sorts into.
    let word = lane0 & ((1 << KEY_WORD_BITS) - 1);
    (word >> (KEY_WORD_BITS - log_shards.min(KEY_WORD_BITS))) as usize
}

/// ⭐ U1 — the bits of a tag's key word (`whir_rec_block::KEY_WORD_BITS`): the most shards the rule names.
pub const KEY_WORD_BITS: u32 = usdm_decider::whir_rec_block::KEY_WORD_BITS;

/// The root over `roots` (a power of two of them; the shards' tree), by the commitment's compression.
#[must_use]
pub fn roots_root(roots: &[Lanes]) -> Lanes {
    let mut level: Vec<Lanes> = roots.to_vec();
    while level.len() > 1 {
        level = level.chunks(2).map(|p| comp_native(&p[0], p.get(1).unwrap_or(&p[0]))).collect();
    }
    level.first().copied().unwrap_or([<Fa4 as p3_field::PrimeCharacteristicRing>::ZERO; 8])
}

/// The epoch's tree by shard, as one node holds it.
#[derive(Clone, Debug)]
pub struct ShardImt {
    log_shards: u32,
    /// `Some` for a shard this node holds (custodies), `None` for one it follows by root only.
    held: Vec<Option<Box<EpochImt>>>,
    /// The root of every shard this node does not hold (an empty tree's root until that shard's proven fold says otherwise).
    roots: Vec<Lanes>,
}

impl ShardImt {
    /// A fresh epoch's tree of `2^log_shards` shards, holding exactly the shards `holds` names.
    #[must_use]
    pub fn new(log_shards: u32, holds: impl Fn(usize) -> bool) -> Self {
        let log_shards = log_shards.min(KEY_WORD_BITS); // ⭐ U1
        let n = 1usize << log_shards;
        let empty = EpochImt::new();
        let root0 = empty.root();
        Self {
            log_shards,
            held: (0..n).map(|s| holds(s).then(|| Box::new(empty.clone()))).collect(),
            roots: vec![root0; n],
        }
    }

    /// Shards in this epoch's tree.
    #[must_use]
    pub fn shards(&self) -> usize {
        self.held.len()
    }

    /// Does this node hold shard `s`?
    #[must_use]
    pub fn holds(&self, s: usize) -> bool {
        self.held.get(s).is_some_and(Option::is_some)
    }

    /// FIRST-WINS INSERT of `tag` into its shard: `Some(Some(witness))` when it entered, `Some(None)` when the shard's tree refused
    /// it (`EpochImt::insert`: it is in the epoch already — a loser, the spend it names is refused — or it is outside the sentinels,
    /// or the shard's tree is FULL), `None` when this node does not hold the shard (its custodians decide). ⛔ A FULL shard must
    /// never refuse an honest tag (that would censor a valid spend): the epoch closes on capacity BEFORE any shard fills (V3's
    /// epoch rule, §9.4: a shard is ≤ 2^IMT_DEPTH tags an epoch, and the close is decided from the shards' counts).
    pub fn insert(&mut self, tag: &Lanes) -> Option<Option<InsertWitness>> {
        let s = shard_of(tag, self.log_shards);
        self.held.get_mut(s)?.as_mut().map(|t| t.insert(tag))
    }

    /// Adopt shard `s`'s root from its proven fold (a shard this node does not hold); `false` for a held shard (its own tree is
    /// the authority) or an out-of-range shard.
    pub fn adopt_root(&mut self, s: usize, root: Lanes) -> bool {
        match self.held.get(s) {
            Some(None) => {
                self.roots[s] = root;
                true
            }
            _ => false,
        }
    }

    /// Shard `s`'s root: its own tree's when held, the adopted one otherwise.
    #[must_use]
    pub fn shard_root(&self, s: usize) -> Option<Lanes> {
        match self.held.get(s)? {
            Some(t) => Some(t.root()),
            None => self.roots.get(s).copied(),
        }
    }

    /// The epoch root: the shards' roots under one tree.
    #[must_use]
    pub fn root(&self) -> Lanes {
        let rs: Vec<Lanes> = (0..self.shards()).filter_map(|s| self.shard_root(s)).collect();
        roots_root(&rs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeCharacteristicRing;

    fn tag(bucket: u32, salt: u32) -> Lanes {
        let mut t = [Fa4::ZERO; 8];
        t[0] = Fa4::from_u32(bucket << BUCKET_SHIFT);
        t[1] = Fa4::from_u32(salt + 1);
        t
    }

    /// First-wins inside a shard, independence across shards, and one epoch root that two nodes holding DIFFERENT shards agree on
    /// once each adopts the other's roots (the merged proof's job, laid natively here). A production block's 256 tag slots
    /// (`cover::BLOCK_FIXED_NULLIFIER_COUNT`) across 16 shards.
    /// TWO-PARTY-REVIEWED: two independent `ShardImt`s (custodian A holds shards 0-7, custodian B shards 8-15), each deciding only
    /// its own shards' first-wins and adopting the other's roots; the assertion is that the two AGREE on one epoch root.
    #[test]
    fn v3_a_shard_tree_is_first_wins_by_shard_and_two_custodians_agree_on_the_root() {
        // PRODUCTION-SCALE-REVIEWED: the shard count is set per epoch from the measured custody bandwidth (no single production
        // value); 16 is a day-one count, and the tags are a production block's 256 slots.
        let log = 4;
        let half = 1usize << (log - 1);
        let mut a = ShardImt::new(log, |s| s < half);
        let mut b = ShardImt::new(log, |s| s >= half);
        let tags: Vec<Lanes> = (0..256u32).map(|i| tag(i * 32 % 8192, i)).collect();
        for t in &tags {
            let s = shard_of(t, log);
            let (mine, other) = if s < half { (&mut a, &mut b) } else { (&mut b, &mut a) };
            assert!(matches!(mine.insert(t), Some(Some(_))), "a fresh tag enters its shard");
            assert!(other.insert(t).is_none(), "a node that does not hold the shard does not decide");
            assert!(matches!(mine.insert(t), Some(None)), "the same tag again is a loser (first-wins)");
        }
        for s in 0..a.shards() {
            if a.holds(s) {
                assert!(b.adopt_root(s, a.shard_root(s).expect("held")));
            } else {
                assert!(a.adopt_root(s, b.shard_root(s).expect("held")));
            }
        }
        assert_eq!(a.root(), b.root(), "two custodians of different shards hold one epoch root");
        assert!(!a.adopt_root(0, [Fa4::ONE; 8]), "a held shard's root is its own tree's, never adopted");
        let before = a.root();
        assert!(a.adopt_root(half, [Fa4::ONE; 8]));
        assert_ne!(a.root(), before, "a shard's root moves the epoch root");
    }

    /// The epoch root IS `roots_root` over the shards' roots in shard order, and `roots_root` is the commitment's binary tree:
    /// one root is itself, two are one compression, four are two levels; the order of the shards is bound (a swap moves it).
    /// TWO-PARTY-REVIEWED: a pure function of the shard roots, one side by nature; the two custodians that must agree on it are
    /// `v3_a_shard_tree_is_first_wins_by_shard_and_two_custodians_agree_on_the_root` above.
    #[test]
    fn v3_the_epoch_root_is_the_binary_tree_of_the_shard_roots_in_order() {
        let r: Vec<Lanes> = (0..4u32).map(|i| tag(i, 7 * i)).collect();
        assert_eq!(roots_root(&r[..1]), r[0], "one shard: its root is the epoch root");
        assert_eq!(roots_root(&r[..2]), comp_native(&r[0], &r[1]));
        assert_eq!(roots_root(&r), comp_native(&comp_native(&r[0], &r[1]), &comp_native(&r[2], &r[3])));
        assert_ne!(roots_root(&[r[1], r[0], r[2], r[3]]), roots_root(&r), "⛔ the shards' order is not bound");
        assert_eq!(roots_root(&[]), [Fa4::ZERO; 8], "no shard: the zero root");
        let mut t = ShardImt::new(2, |_| false);
        for (s, root) in r.iter().enumerate() {
            assert!(t.adopt_root(s, *root));
        }
        assert_eq!(t.root(), roots_root(&r), "a node following every shard by root holds roots_root of them");
    }
}
