// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐ CERT-SETTLE-HASHSIG (docs/MODEL-NODE-GAP-DEEP-AUDIT-20261128.md, CERT-SETTLE design read 4) — A LOCK VOTE SIGNED BY A POSEIDON2
//! HASH-BASED SIGNATURE, SO A QUORUM OF VOTES CAN BE VERIFIED INSIDE A SPEND PROOF.
//!
//! WHY: a spend of a note whose payment has not folded proves its parent's lock certificate inside its own proof (read 4), so no node
//! holds certificates. Today's locks are ML-DSA-65; 43 lattice verifies inside a proof is past a phone's budget. A hash-based vote is
//! verified with the permutation the circuit already proves (the committed door's Poseidon2 sponge, `hiding_decider::SpongeHash`), so a
//! quorum is a few thousand permutations in circuit.
//!
//! BORROWED, IN ITS PROVEN SHAPE: generalized XMSS over an incomparable (target-sum) encoding — Drake, Khovratovich, Kudinov, Wagner,
//! "Hash-Based Multi-Signatures for Post-Quantum Ethereum" (ePrint 2025/055), as instantiated by the leanSig reference
//! (github.com/leanEthereum/leanSig, `instantiations_aborting::lifetime_2_to_the_32`, READ 2026-11-28): KoalaBear (this chain's field),
//! DIMENSION v = 46 chains, BASE w = 8, TARGET_SUM 200, the aborting hypercube message hash with Z = 8 digits a field element and Q = 127
//! (HHKTW26, ePrint 2026/016 §6.1: KoalaBear's p = 127 · 8^8 + 1, so an output element aborts only at p − 1), PARAMETER_LEN 5,
//! RAND_LEN 7, HASH_LEN 8, MSG_LEN 9 field elements.
//! DEVIATIONS FROM leanSig, each stated: (1) the permutation is this chain's Poseidon2 (width 16, `COMMITTED_AIR_SEED`), not Poseidon1
//! width 16/24, so every hash is the committed door's sponge (rate 8) or its compression; the parameters' security analysis is in the
//! hash-as-random-oracle model and carries over, an AI RESISTANT (d) named below; (2) the chain-start PRF is the same sponge keyed by an
//! 8-element seed (leanSig: SHAKE to field), so the whole scheme is one primitive; (3) tweaks are field elements with a domain tag (not
//! leanSig's byte packing); (4) the key keeps leanSig's top tree and two bottom trees ([`VoteKey`]).
//!
//! VERIFY COST (counted from the code below): Σ(w − 1 − xᵢ) = 46·7 − 200 = 122 chain steps (one permutation each), the leaf sponge over
//! 3 + 368 words (47 permutations), the message hash (3), and the path (3 a tree level): ≈ 172 + 3·d permutations a vote for a key of
//! Merkle depth d (a constant of the key, at most [`MAX_DEPTH`]). SIGNATURE: 7 + 46·8 + 8·d field elements (d = 20: 535, 2,140 B).
//! SOUNDNESS / AI RESISTANT: (d) — unforgeability rests on Poseidon2 behaving as a random oracle / tweakable hash at 8-element digests
//! (≈ 248 bits), with the target-sum encoding's incomparability (DKKW25: a forgery needs a codeword dominating a signed one, which a fixed
//! digit sum rules out); the primitive is replaceable at a fork height. STATEFUL: a (key, epoch) pair signs ONCE; [`VoteKey::sign`]
//! refuses an epoch it already signed, and a validator's epoch is its own round counter.
//! PQ: hash-only. PRIVACY: a vote signs a lock statement the lock already names; nothing new. SCALE: constant per vote; a validator signs
//! one root a round, never one a payment (read 4's batching), so a key's lifetime counts rounds, not payments.

use std::collections::BTreeSet;
use std::vec::Vec;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::{CryptographicHasher, PseudoCompressionFunction};
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};

use crate::hiding_decider::{CompressHash, Fa4, Perm16, SpongeHash};

pub const DIMENSION: usize = 46;
pub const BASE: usize = 8;
pub const TARGET_SUM: usize = 200;
pub const Z: usize = 8;
pub const Q: u32 = 127;
pub const PARAM_LEN: usize = 5;
pub const RAND_LEN: usize = 7;
pub const HASH_LEN: usize = 8;
pub const MSG_LEN: usize = 9;
/// The deepest key tree this native form builds (2^24 epochs); a key's depth is its own constant.
pub const MAX_DEPTH: usize = 24;
/// The message hash's output elements: ⌈v / z⌉.
const MSG_FE: usize = DIMENSION.div_ceil(Z);

const DOM_PRF: u32 = 0x5653_0001;
const DOM_CHAIN: u32 = 0x5653_0002;
const DOM_LEAF: u32 = 0x5653_0003;
const DOM_NODE: u32 = 0x5653_0004;
const DOM_MSG: u32 = 0x5653_0005;

pub type Digest = [Fa4; HASH_LEN];

fn perm() -> Perm16 {
    let mut rng = SmallRng::seed_from_u64(crate::committed_air::COMMITTED_AIR_SEED);
    Perm16::new_from_rng_128(&mut rng)
}

struct Hashes {
    sponge: SpongeHash,
    comp: CompressHash,
}

impl Hashes {
    fn new() -> Self {
        let p = perm();
        Self { sponge: SpongeHash::new(p.clone()), comp: CompressHash::new(p) }
    }
    fn sponge(&self, words: &[Fa4]) -> Digest {
        self.sponge.hash_iter(words.iter().copied())
    }
    /// One chain step: the compression of `[DOM_CHAIN, param, epoch, chain·2^8 + pos]` beside the value (one permutation).
    fn step(&self, param: &[Fa4; PARAM_LEN], epoch: u32, chain: usize, pos: usize, v: &Digest) -> Digest {
        let mut left = [Fa4::ZERO; HASH_LEN];
        left[0] = Fa4::from_u32(DOM_CHAIN);
        left[1..1 + PARAM_LEN].copy_from_slice(param);
        left[6] = Fa4::from_u32(epoch);
        left[7] = Fa4::from_u32(((chain as u32) << 8) | pos as u32);
        self.comp.compress([left, *v])
    }
    /// `steps` chain steps from position `from` (at most `BASE − 1`, a constant).
    fn chain(&self, param: &[Fa4; PARAM_LEN], epoch: u32, chain: usize, from: usize, steps: usize, start: &Digest) -> Digest {
        let mut v = *start;
        for s in 0..steps.min(BASE - 1) {
            v = self.step(param, epoch, chain, from + s, &v);
        }
        v
    }
    fn leaf(&self, param: &[Fa4; PARAM_LEN], epoch: u32, ends: &[Digest]) -> Digest {
        let mut w = vec![Fa4::from_u32(DOM_LEAF)];
        w.extend_from_slice(param);
        w.push(Fa4::from_u32(epoch));
        for e in ends {
            w.extend_from_slice(e);
        }
        self.sponge(&w)
    }
    fn node(&self, param: &[Fa4; PARAM_LEN], level: usize, index: u32, l: &Digest, r: &Digest) -> Digest {
        let mut w = vec![Fa4::from_u32(DOM_NODE)];
        w.extend_from_slice(param);
        w.push(Fa4::from_u32(index));
        w.push(Fa4::from_u32(level as u32));
        w.extend_from_slice(l);
        w.extend_from_slice(r);
        self.sponge(&w)
    }
    fn start(&self, seed: &Digest, epoch: u32, chain: usize) -> Digest {
        let mut w = vec![Fa4::from_u32(DOM_PRF)];
        w.extend_from_slice(seed);
        w.push(Fa4::from_u32(epoch));
        w.push(Fa4::from_u32(chain as u32));
        self.sponge(&w)
    }
}

/// ⭐ The aborting hypercube message hash, then the target-sum check: the 46 base-8 digits of a vote on `msg` at `epoch` under `rand`,
/// or `None` when an output element aborts (it is p − 1) or the digits do not sum to [`TARGET_SUM`] (the signer then draws another
/// `rand`; the verifier refuses).
fn encode(h: &Hashes, param: &[Fa4; PARAM_LEN], epoch: u32, rand: &[Fa4; RAND_LEN], msg: &[Fa4; MSG_LEN]) -> Option<[usize; DIMENSION]> {
    let mut w = vec![Fa4::from_u32(DOM_MSG)];
    w.extend_from_slice(param);
    w.push(Fa4::from_u32(epoch));
    w.extend_from_slice(rand);
    w.extend_from_slice(msg);
    let out = h.sponge(&w);
    let limit = Q * (BASE as u32).pow(Z as u32);
    let mut digits = [0usize; DIMENSION];
    let mut k = 0;
    for a in &out[..MSG_FE] {
        let a = a.as_canonical_u32();
        if a >= limit {
            return None;
        }
        let mut d = a / Q;
        for _ in 0..Z {
            if k < DIMENSION {
                digits[k] = (d % BASE as u32) as usize;
                k += 1;
            }
            d /= BASE as u32;
        }
    }
    (digits.iter().sum::<usize>() == TARGET_SUM).then_some(digits)
}

/// A validator's vote key, in leanSig's top-bottom shape (`generalized_xmss.rs` key_gen / advance_preparation, BORROWED): a tree of depth
/// `d` (even) is one TOP tree over `2^(d/2)` bottom-tree roots and `2^(d/2)` BOTTOM trees of `2^(d/2)` leaves each. The key keeps the whole
/// top tree and TWO consecutive bottom trees, so it signs every epoch of those two; [`VoteKey::advance`] drops the older and rebuilds the
/// next from the seed (O(√L) work, in the background), so a key's memory is O(√L) digests, never O(L) (d = 24: 2 × 8,191 + 8,191 nodes,
/// about 0.8 MB). Every node is hashed with its GLOBAL level and index, so the verifier sees one tree of depth d whatever was held.
/// LONG-TERM: a key signs at most 2^d epochs and is then replaced (re-keyed on the custody schedule, its new root recorded with its
/// bond); nothing grows past the key: one top tree, two bottom trees, the set of epochs signed inside the two held bottoms.
pub struct VoteKey {
    param: [Fa4; PARAM_LEN],
    seed: Digest,
    depth: usize,
    /// the top tree's levels, from the bottom roots (level d/2) to the root
    top: Vec<Vec<Digest>>,
    /// the two held bottom trees: (bottom index, levels from the leaves up to the bottom root)
    held: [(u32, Vec<Vec<Digest>>); 2],
    used: BTreeSet<u32>,
}

/// The public key: the parameter, the tree's root and its depth.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VotePk {
    pub param: [Fa4; PARAM_LEN],
    pub root: Digest,
    pub depth: usize,
}

/// A vote: the encoding randomness, one chain value a digit, and the leaf's authentication path.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Vote {
    pub rand: [Fa4; RAND_LEN],
    pub hashes: Vec<Digest>,
    pub path: Vec<Digest>,
}

/// Bottom tree `bi` of a key: its levels from the epoch leaves up to its root, every node at its global level and index.
fn bottom_tree(h: &Hashes, param: &[Fa4; PARAM_LEN], seed: &Digest, half: usize, bi: u32) -> Vec<Vec<Digest>> {
    let first = bi << half;
    let leaves: Vec<Digest> = (first..first + (1u32 << half))
        .map(|e| {
            let ends: Vec<Digest> = (0..DIMENSION).map(|c| h.chain(param, e, c, 0, BASE - 1, &h.start(seed, e, c))).collect();
            h.leaf(param, e, &ends)
        })
        .collect();
    let mut t = vec![leaves];
    while t.last().map_or(0, Vec::len) > 1 {
        let lvl = t.len() - 1;
        let base_idx = bi << (half - lvl - 1);
        let up: Vec<Digest> = t[lvl].chunks(2).enumerate().map(|(i, p)| h.node(param, lvl, base_idx + i as u32, &p[0], &p[1])).collect();
        t.push(up);
    }
    t
}

impl VoteKey {
    /// A key for `2^depth` epochs (`depth` even, 2 ≤ depth ≤ [`MAX_DEPTH`]) from a 256-bit secret (OS entropy in production; the pins pass
    /// a fixed one). Generation computes every bottom root once (O(L) hashing, the cost of any Merkle-rooted hash signature, done once
    /// a key in the background) and keeps the top tree and bottom trees 0 and 1.
    #[must_use]
    pub fn generate(secret: [u8; 32], depth: usize) -> Option<Self> {
        if depth < 2 || depth > MAX_DEPTH || depth % 2 != 0 {
            return None;
        }
        let half = depth / 2;
        let mut rng = SmallRng::from_seed(secret);
        let param: [Fa4; PARAM_LEN] = core::array::from_fn(|_| rng.random());
        let seed: Digest = core::array::from_fn(|_| rng.random());
        let h = Hashes::new();
        let mut held0 = None;
        let mut held1 = None;
        let mut roots = Vec::with_capacity(1 << half);
        for bi in 0..1u32 << half {
            let t = bottom_tree(&h, &param, &seed, half, bi);
            roots.push(t.last().expect("a bottom root")[0]);
            match bi {
                0 => held0 = Some(t),
                1 => held1 = Some(t),
                _ => {}
            }
        }
        let mut top = vec![roots];
        while top.last().map_or(0, Vec::len) > 1 {
            let lvl = half + top.len() - 1;
            let row = top.len() - 1;
            let up: Vec<Digest> = top[row].chunks(2).enumerate().map(|(i, p)| h.node(&param, lvl, i as u32, &p[0], &p[1])).collect();
            top.push(up);
        }
        Some(Self { param, seed, depth, top, held: [(0, held0?), (1, held1?)], used: BTreeSet::new() })
    }

    #[must_use]
    pub fn public(&self) -> VotePk {
        VotePk { param: self.param, root: self.top.last().expect("a root")[0], depth: self.depth }
    }

    /// The epochs the key can sign now: the two held bottom trees' range.
    #[must_use]
    pub fn prepared(&self) -> core::ops::Range<u64> {
        let half = self.depth / 2;
        (u64::from(self.held[0].0) << half)..((u64::from(self.held[1].0) + 1) << half)
    }

    /// leanSig's `advance_preparation`: drop the older held bottom tree and rebuild the next one from the seed (O(√L) hashing). `false`
    /// when the key has no bottom tree past the held ones (it is then to be replaced). Epochs signed in the dropped bottom are forgotten
    /// with it: they lie below [`Self::prepared`], which `sign` refuses, so none can be signed again.
    pub fn advance(&mut self) -> bool {
        let half = self.depth / 2;
        let next = self.held[1].0 + 1;
        if next >= 1u32 << half {
            return false;
        }
        let h = Hashes::new();
        let t = bottom_tree(&h, &self.param, &self.seed, half, next);
        let floor = self.held[1].0 << half;
        self.used.retain(|&e| e >= floor);
        self.held[0] = core::mem::replace(&mut self.held[1], (next, t));
        true
    }

    /// Sign `msg` at `epoch`, ONCE: an epoch already signed, one outside [`Self::prepared`] (below it: a dropped bottom, never re-signed;
    /// above it: not prepared yet), or one past the key's lifetime is refused. `rng` draws the encoding's randomness until the target sum
    /// is met (expected tries: the inverse of the target-sum probability, NOT MEASURED here).
    pub fn sign(&mut self, epoch: u32, msg: &[Fa4; MSG_LEN], rng: &mut SmallRng) -> Option<Vote> {
        let half = self.depth / 2;
        if !self.prepared().contains(&u64::from(epoch)) || !self.used.insert(epoch) {
            return None;
        }
        let bi = epoch >> half;
        let bt = &self.held.iter().find(|(i, _)| *i == bi)?.1;
        let h = Hashes::new();
        let (rand, digits) = loop {
            let rand: [Fa4; RAND_LEN] = core::array::from_fn(|_| rng.random());
            if let Some(d) = encode(&h, &self.param, epoch, &rand, msg) {
                break (rand, d);
            }
        };
        let hashes = (0..DIMENSION).map(|c| h.chain(&self.param, epoch, c, 0, digits[c], &h.start(&self.seed, epoch, c))).collect();
        let local = epoch & ((1u32 << half) - 1);
        let mut path: Vec<Digest> = bt[..half].iter().enumerate().map(|(lvl, row)| row[((local as usize) >> lvl) ^ 1]).collect();
        path.extend(self.top[..half].iter().enumerate().map(|(lvl, row)| row[((bi as usize) >> lvl) ^ 1]));
        Some(Vote { rand, hashes, path })
    }
}

/// ⭐ VERIFY a vote on `msg` at `epoch` under `pk`: the digits re-derived (abort or a wrong sum refuses), every chain walked to its end,
/// the leaf hashed and its path walked to the root. Fail-closed; never panics.
#[must_use]
pub fn verify(pk: &VotePk, epoch: u32, msg: &[Fa4; MSG_LEN], vote: &Vote) -> bool {
    if pk.depth == 0 || pk.depth > MAX_DEPTH || u64::from(epoch) >= 1u64 << pk.depth || vote.hashes.len() != DIMENSION || vote.path.len() != pk.depth {
        return false;
    }
    let h = Hashes::new();
    let Some(digits) = encode(&h, &pk.param, epoch, &vote.rand, msg) else { return false };
    let ends: Vec<Digest> = (0..DIMENSION).map(|c| h.chain(&pk.param, epoch, c, digits[c], BASE - 1 - digits[c], &vote.hashes[c])).collect();
    let mut node = h.leaf(&pk.param, epoch, &ends);
    let mut idx = epoch;
    for (lvl, sib) in vote.path.iter().enumerate() {
        node = if idx & 1 == 0 { h.node(&pk.param, lvl, idx >> 1, &node, sib) } else { h.node(&pk.param, lvl, idx >> 1, sib, &node) };
        idx >>= 1;
    }
    node == pk.root
}

// ── THE ROUND: one vote over every statement locked since the last vote (CERT-SETTLE design read 4's batching) ─────────────────────
//
// Each validator signs with its own vote key (generated from its own secret, never shared), and a hash vote spends one epoch of it, so a
// validator cannot vote once a payment at 2,000 payments/s (a 2^24-epoch key would last about 2.3 hours under one committee). It votes
// once a ROUND instead: every statement it locked since its previous vote becomes a leaf of a round tree, and one vote signs the tree's
// root; a payment's lock is that vote plus the statement's path in the round tree.
// A round closes as soon as the previous vote is at least [`MIN_ROUND_MS`] old, so an idle validator signs an ask at once and a busy one
// adds at most [`MIN_ROUND_MS`] (bounded: P9 + ≤ 20 ms, against P9's 1,737 ms p50 and its 2,000 ms target); the epochs it spends are
// at most 1000 / MIN_ROUND_MS a second (50/s: a 2^24-epoch key lasts ≥ 3.9 days, replaced on the custody schedule).
// The leaf is field-native (the statement's parts packed to field elements and hashed with the sponge), so a spend proof can recompute it
// from its parent's tags and outputs (CERT-SETTLE-CARRY) with the same permutation, never blake3 in circuit.

/// The shortest gap between two of a validator's round votes.
pub const MIN_ROUND_MS: u64 = 20;
/// The deepest round tree: 2^16 statements a round (a fixed work bound; a fuller round closes and the rest ride the next).
pub const ROUND_MAX_DEPTH: usize = 16;
pub const DOM_RLEAF: u32 = 0x5653_0011;
pub const DOM_RNODE: u32 = 0x5653_0012;
pub const DOM_RMSG: u32 = 0x5653_0013;
/// The field elements a 32-byte value packs to: eight of 30 bits and one of 16.
pub const BYTES_FE: usize = 9;

/// A 32-byte value as [`BYTES_FE`] field elements (little-endian bits, 30 a limb, the last 16): injective, every limb below p.
#[must_use]
pub fn bytes_fe(b: &[u8; 32]) -> [Fa4; BYTES_FE] {
    let mut out = [Fa4::ZERO; BYTES_FE];
    let mut acc: u64 = 0;
    let mut bits = 0u32;
    let mut k = 0;
    for &byte in b {
        acc |= u64::from(byte) << bits;
        bits += 8;
        while bits >= 30 && k < BYTES_FE - 1 {
            out[k] = Fa4::from_u32((acc & ((1 << 30) - 1)) as u32);
            acc >>= 30;
            bits -= 30;
            k += 1;
        }
    }
    out[BYTES_FE - 1] = Fa4::from_u32(acc as u32);
    out
}

/// ⭐ A note commitment's eight field lanes: its canonical digest form (`poseidon2_compress::digest_from_bytes`, the chain's ONE note
/// leaf, `spend_frontier::note_leaf_of`), or for bytes that are not one (a cover slot) the hash the node's leaf rule falls back to.
/// A spend's `leaf_commit` is built from the same lanes, so the certified-output branch binds its note with no second encoding.
#[must_use]
pub fn cm_lanes(b: &[u8; 32]) -> Digest {
    let d = crate::poseidon2_compress::digest_from_bytes(b).unwrap_or_else(|| crate::poseidon2_compress::hash32_to_digest(b));
    d.map(|x| Fa4::from_u64(x))
}

/// ⭐ A locked statement's round leaf: the network's tag, the spend's two real tags (256-bit blake3 values, packed by [`bytes_fe`]: a
/// nullifier is not a digest encoding), its two outputs (note commitments, by [`cm_lanes`]) and the lock's expiry, hashed with the
/// sponge — every part a lock ask states (`spend_lock::LockAsk`), so the validator builds it from the ask and a spend proof from its
/// parent payment.
#[must_use]
pub fn round_leaf(network: Fa4, tags: &[[u8; 32]; 2], out0: &[u8; 32], out1: &[u8; 32], expiry: u64) -> Digest {
    let mut w = vec![Fa4::from_u32(DOM_RLEAF), network];
    for t in tags {
        w.extend_from_slice(&bytes_fe(t));
    }
    for o in [out0, out1] {
        w.extend_from_slice(&cm_lanes(o));
    }
    w.push(Fa4::from_u32((expiry & 0x3fff_ffff) as u32));
    w.push(Fa4::from_u32((expiry >> 30) as u32 & 0x3fff_ffff));
    Hashes::new().sponge(&w)
}

/// The message a round vote signs: the domain and the round tree's root.
#[must_use]
pub fn round_msg(root: &Digest) -> [Fa4; MSG_LEN] {
    let mut m = [Fa4::ZERO; MSG_LEN];
    m[0] = Fa4::from_u32(DOM_RMSG);
    m[1..].copy_from_slice(root);
    m
}

fn round_node(h: &Hashes, level: usize, index: u32, l: &Digest, r: &Digest) -> Digest {
    let mut w = vec![Fa4::from_u32(DOM_RNODE), Fa4::from_u32(level as u32), Fa4::from_u32(index)];
    w.extend_from_slice(l);
    w.extend_from_slice(r);
    h.sponge(&w)
}

/// The round tree over `leaves` (padded with zero digests to a power of two, at least two), its levels from the leaves up.
fn round_tree(leaves: &[Digest]) -> Option<Vec<Vec<Digest>>> {
    if leaves.is_empty() || leaves.len() > 1 << ROUND_MAX_DEPTH {
        return None;
    }
    let h = Hashes::new();
    let mut row = leaves.to_vec();
    row.resize(leaves.len().next_power_of_two().max(2), [Fa4::ZERO; HASH_LEN]);
    let mut t = vec![row];
    while t.last().map_or(0, Vec::len) > 1 {
        let lvl = t.len() - 1;
        let up: Vec<Digest> = t[lvl].chunks(2).enumerate().map(|(i, p)| round_node(&h, lvl, i as u32, &p[0], &p[1])).collect();
        t.push(up);
    }
    Some(t)
}

/// One statement's lock under a round vote: the vote's epoch, the round root, the vote, and the statement's index and path in the round.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RoundLock {
    pub epoch: u32,
    pub root: Digest,
    pub vote: Vote,
    pub index: u32,
    pub path: Vec<Digest>,
}

/// ⭐ VERIFY a round lock for `leaf` under `pk`: the path walks `leaf` at `index` to the round root, and the vote signs that root at the
/// lock's epoch. Fail-closed; never panics.
#[must_use]
pub fn verify_round_lock(pk: &VotePk, leaf: &Digest, lock: &RoundLock) -> bool {
    let d = lock.path.len();
    if d == 0 || d > ROUND_MAX_DEPTH || u64::from(lock.index) >= 1u64 << d {
        return false;
    }
    let h = Hashes::new();
    let mut node = *leaf;
    let mut idx = lock.index;
    for (lvl, sib) in lock.path.iter().enumerate() {
        node = if idx & 1 == 0 { round_node(&h, lvl, idx >> 1, &node, sib) } else { round_node(&h, lvl, idx >> 1, sib, &node) };
        idx >>= 1;
    }
    node == lock.root && verify(pk, lock.epoch, &round_msg(&lock.root), &lock.vote)
}

/// ⭐ A validator's round signer, per validator: its own vote key, the next epoch it signs and when it last signed. One owner (that
/// validator's lock signer), so an epoch is spent once.
pub struct RoundSigner {
    key: VoteKey,
    next: u32,
    last_ms: Option<u64>,
    /// The encoding randomness' source, seeded from the validator's own entropy at construction.
    rng: SmallRng,
}

impl RoundSigner {
    /// A signer over `key`, drawing its encoding randomness from `seed` (OS entropy in production, a fixed seed in the pins).
    #[must_use]
    pub fn new(key: VoteKey, seed: [u8; 32]) -> Self {
        let next = key.prepared().start as u32;
        Self { key, next, last_ms: None, rng: SmallRng::from_seed(seed) }
    }

    /// A signer over `key` that resumes at epoch `next` (every epoch below it is treated as spent: a restart resumes past the last epoch
    /// its write-ahead record named, so no epoch is signed twice). `None` when `next` is past the key.
    #[must_use]
    pub fn resume(key: VoteKey, seed: [u8; 32], next: u32) -> Option<Self> {
        let mut s = Self::new(key, seed);
        while !s.key.prepared().contains(&u64::from(next)) {
            if !s.key.advance() {
                return None;
            }
        }
        s.next = next;
        Some(s)
    }

    /// The epoch the next round spends (the caller's write-ahead record stores `next_epoch() + 1` before [`Self::close_round`]).
    #[must_use]
    pub fn next_epoch(&self) -> u32 {
        self.next
    }

    #[must_use]
    pub fn public(&self) -> VotePk {
        self.key.public()
    }

    /// Whether a round may close at `now_ms` (the previous vote is at least [`MIN_ROUND_MS`] old).
    #[must_use]
    pub fn ready(&self, now_ms: u64) -> bool {
        self.last_ms.is_none_or(|t| now_ms >= t.saturating_add(MIN_ROUND_MS))
    }

    /// Close a round over `leaves` (every statement locked since the previous round) at `now_ms`: one vote over the round root, and one
    /// [`RoundLock`] a leaf in `leaves`' order. `None` when the round may not close yet, holds no leaf or more than the round bound, or the
    /// key is spent (every epoch signed: it is then replaced). The key advances its preparation once the older held bottom tree is used
    /// up, so the next epoch is always prepared while the key has epochs left.
    pub fn close_round(&mut self, leaves: &[Digest], now_ms: u64) -> Option<Vec<RoundLock>> {
        if !self.ready(now_ms) {
            return None;
        }
        let t = round_tree(leaves)?;
        let root = t.last()?[0];
        while !self.key.prepared().contains(&u64::from(self.next)) {
            if u64::from(self.next) < self.key.prepared().start || !self.key.advance() {
                return None;
            }
        }
        let epoch = self.next;
        let vote = self.key.sign(epoch, &round_msg(&root), &mut self.rng)?;
        self.next = epoch.checked_add(1)?;
        self.last_ms = Some(now_ms);
        let depth = t.len() - 1;
        Some(
            (0..leaves.len())
                .map(|i| RoundLock {
                    epoch,
                    root,
                    vote: vote.clone(),
                    index: i as u32,
                    path: t[..depth].iter().enumerate().map(|(lvl, row)| row[(i >> lvl) ^ 1]).collect(),
                })
                .collect(),
        )
    }
}

// ── RL7: THE LOCK COMMITTEE'S VOTE KEYS AS ONE ROOT ─────────────────────────────────────────────────────────────────────────────────
//
// A spend proof that carries its parent's certificate (CERT-SETTLE-CARRY) must know each voter's vote key and weight without ML-DSA and
// without the node's validator set. The lock committee of a shard at an epoch (`ValidatorSet::lock_committee`, at most 256 members, 64
// today) is committed as a fixed-depth Poseidon2 tree of (id, vote key, weight) leaves, its total weight bound into the commitment, so a
// proof shows each counted voter's leaf under it and two thirds of the bound total. Every node derives the same commitment from the
// same chain (the committee rule and the registered vote keys are chain state), so the block door recomputes it, never trusts it.

/// The committee tree's fixed depth: 2^8 = 256 members at most (a constant circuit shape).
pub const COMMITTEE_DEPTH: usize = 8;
pub const DOM_CLEAF: u32 = 0x5653_0021;
pub const DOM_CNODE: u32 = 0x5653_0022;
const DOM_CROOT: u32 = 0x5653_0023;

/// A weight as four 30-bit limbs (`None` past 2^120).
#[must_use]
pub fn weight_fe(w: u128) -> Option<[Fa4; 4]> {
    if w >> 120 != 0 {
        return None;
    }
    Some(core::array::from_fn(|i| Fa4::from_u32(((w >> (30 * i)) & 0x3fff_ffff) as u32)))
}

/// ⭐ One member's leaf: its 32-byte id, whether it has a vote key, the key (zeros when none: such a member weighs in the total but no
/// round lock of it verifies), and its weight.
#[must_use]
pub fn committee_leaf(id: &[u8; 32], key: Option<&VotePk>, weight: u128) -> Option<Digest> {
    let mut w = vec![Fa4::from_u32(DOM_CLEAF)];
    w.extend_from_slice(&bytes_fe(id));
    match key {
        Some(k) => {
            w.push(Fa4::ONE);
            w.extend_from_slice(&k.param);
            w.extend_from_slice(&k.root);
            w.push(Fa4::from_u32(k.depth as u32));
        }
        None => w.extend(core::iter::repeat_n(Fa4::ZERO, 1 + PARAM_LEN + HASH_LEN + 1)),
    }
    w.extend_from_slice(&weight_fe(weight)?);
    Some(Hashes::new().sponge(&w))
}

fn committee_node(h: &Hashes, level: usize, index: u32, l: &Digest, r: &Digest) -> Digest {
    let mut w = vec![Fa4::from_u32(DOM_CNODE), Fa4::from_u32(level as u32), Fa4::from_u32(index)];
    w.extend_from_slice(l);
    w.extend_from_slice(r);
    h.sponge(&w)
}

/// The commitment a proof states: the tree's root, the total weight and the member count, hashed once.
#[must_use]
pub fn committee_commit(tree_root: &Digest, total: u128, count: usize) -> Option<Digest> {
    let mut w = vec![Fa4::from_u32(DOM_CROOT)];
    w.extend_from_slice(tree_root);
    w.extend_from_slice(&weight_fe(total)?);
    w.push(Fa4::from_u32(u32::try_from(count).ok()?));
    Some(Hashes::new().sponge(&w))
}

/// ⭐ A lock committee's tree, in committee order (the order `ValidatorSet::lock_committee` draws), padded with zero leaves to
/// [`COMMITTEE_DEPTH`].
pub struct CommitteeTree {
    tree: Vec<Vec<Digest>>,
    pub total: u128,
    pub count: usize,
}

impl CommitteeTree {
    /// `None` for more members than the depth holds, a weight past 2^120, or a total that overflows.
    #[must_use]
    pub fn new(members: &[([u8; 32], Option<VotePk>, u128)]) -> Option<Self> {
        if members.len() > 1 << COMMITTEE_DEPTH {
            return None;
        }
        let mut total: u128 = 0;
        let mut row = Vec::with_capacity(1 << COMMITTEE_DEPTH);
        for (id, k, w) in members {
            total = total.checked_add(*w)?;
            row.push(committee_leaf(id, k.as_ref(), *w)?);
        }
        weight_fe(total)?;
        row.resize(1 << COMMITTEE_DEPTH, [Fa4::ZERO; HASH_LEN]);
        let h = Hashes::new();
        let mut tree = vec![row];
        while tree.last().map_or(0, Vec::len) > 1 {
            let lvl = tree.len() - 1;
            let up: Vec<Digest> = tree[lvl].chunks(2).enumerate().map(|(i, p)| committee_node(&h, lvl, i as u32, &p[0], &p[1])).collect();
            tree.push(up);
        }
        Some(Self { tree, total, count: members.len() })
    }

    #[must_use]
    pub fn root(&self) -> Digest {
        self.tree.last().expect("a root")[0]
    }

    /// The commitment a proof states ([`committee_commit`]).
    #[must_use]
    pub fn commit(&self) -> Digest {
        committee_commit(&self.root(), self.total, self.count).expect("a total within 2^120, checked at construction")
    }

    /// Member `i`'s path (`None` past the members).
    #[must_use]
    pub fn path(&self, i: usize) -> Option<Vec<Digest>> {
        (i < self.count).then(|| self.tree[..COMMITTEE_DEPTH].iter().enumerate().map(|(lvl, row)| row[(i >> lvl) ^ 1]).collect())
    }
}

/// ⭐ VERIFY that `leaf` is member `index` of the committee committed by `commit` (with its stated `tree_root`, `total` and `count`):
/// the commitment re-derives, the index is a member's, and the path walks the leaf to the tree root. Fail-closed; never panics.
#[must_use]
pub fn verify_committee_member(commit: &Digest, tree_root: &Digest, total: u128, count: usize, index: usize, leaf: &Digest, path: &[Digest]) -> bool {
    if path.len() != COMMITTEE_DEPTH || index >= count || count > 1 << COMMITTEE_DEPTH || committee_commit(tree_root, total, count).as_ref() != Some(commit) {
        return false;
    }
    let h = Hashes::new();
    let mut node = *leaf;
    let mut idx = index as u32;
    for (lvl, sib) in path.iter().enumerate() {
        node = if idx & 1 == 0 { committee_node(&h, lvl, idx >> 1, &node, sib) } else { committee_node(&h, lvl, idx >> 1, sib, &node) };
        idx >>= 1;
    }
    node == *tree_root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(seed: u32) -> [Fa4; MSG_LEN] {
        core::array::from_fn(|i| Fa4::from_u32(seed * 31 + i as u32))
    }

    /// ⭐ CERT-SETTLE-HASHSIG PIN — AN HONEST VOTE VERIFIES AND EVERY LIE IS REFUSED: a key of 2^4 epochs signs two messages at two
    /// prepared epochs (3 and 6) and both verify; LYING — another message, another epoch, one chain value moved, one path sibling moved, the randomness
    /// moved (another encoding), a vote under another validator's key, a short path, a missing chain — each refused; the same epoch is
    /// never signed twice (the stateful rule); an epoch past the lifetime is refused at both ends.
    /// TWO-PARTY-REVIEWED: the signer and the verifier are independent code paths over the same hash; the cross-node claim (a quorum
    /// carried in a spend) is CERT-SETTLE-CARRY's.
    #[test]
    fn cert_settle_a_hash_based_vote_verifies_and_every_lie_is_refused() {
        let mut key = VoteKey::generate([7; 32], 4).expect("a small key");
        let pk = key.public();
        let mut rng = SmallRng::seed_from_u64(11);
        let v3 = key.sign(3, &msg(1), &mut rng).expect("epoch 3 signs");
        let v9 = key.sign(6, &msg(2), &mut rng).expect("epoch 6 signs");
        assert!(verify(&pk, 3, &msg(1), &v3), "an honest vote verifies");
        assert!(verify(&pk, 6, &msg(2), &v9), "an honest vote at another epoch verifies");
        assert_eq!(v3.hashes.len(), DIMENSION);
        assert_eq!(v3.path.len(), 4);
        // LYING votes
        assert!(!verify(&pk, 3, &msg(2), &v3), "⛔ a vote verified on another message");
        assert!(!verify(&pk, 4, &msg(1), &v3), "⛔ a vote verified at another epoch");
        let mut bad = v3.clone();
        bad.hashes[17][3] += Fa4::ONE;
        assert!(!verify(&pk, 3, &msg(1), &bad), "⛔ a moved chain value verified");
        let mut bad = v3.clone();
        bad.path[2][0] += Fa4::ONE;
        assert!(!verify(&pk, 3, &msg(1), &bad), "⛔ a moved path sibling verified");
        let mut bad = v3.clone();
        bad.rand[0] += Fa4::ONE;
        assert!(!verify(&pk, 3, &msg(1), &bad), "⛔ a vote with moved randomness verified");
        let other = VoteKey::generate([8; 32], 4).expect("another key").public();
        assert!(!verify(&other, 3, &msg(1), &v3), "⛔ a vote verified under another validator's key");
        let mut bad = v3.clone();
        bad.path.pop();
        assert!(!verify(&pk, 3, &msg(1), &bad), "⛔ a short path verified");
        let mut bad = v3.clone();
        bad.hashes.pop();
        assert!(!verify(&pk, 3, &msg(1), &bad), "⛔ a vote missing a chain verified");
        // the stateful rule and the lifetime
        assert!(key.sign(3, &msg(5), &mut rng).is_none(), "⛔ an epoch was signed twice");
        assert!(key.sign(16, &msg(1), &mut rng).is_none(), "⛔ an epoch past the lifetime was signed");
        assert!(!verify(&pk, 16, &msg(1), &v3), "⛔ an epoch past the lifetime verified");
    }

    /// ⭐ CERT-SETTLE-HASHSIG PIN — THE TOP-BOTTOM KEY (leanSig's prepared interval): a key of depth 4 holds bottoms 0 and 1 (epochs 0-7);
    /// an epoch of bottom 2 is refused until [`VoteKey::advance`], then signs and verifies under the SAME public key; after the advance
    /// an epoch of the dropped bottom is refused (never re-signed); advancing past the last bottom is refused; an odd depth is refused.
    #[test]
    fn cert_settle_a_top_bottom_key_signs_every_epoch_under_one_root_and_never_twice() {
        let mut key = VoteKey::generate([5; 32], 4).expect("a small key");
        let pk = key.public();
        let mut rng = SmallRng::seed_from_u64(3);
        assert_eq!(key.prepared(), 0..8);
        let a = key.sign(1, &msg(1), &mut rng).expect("bottom 0 signs");
        let b = key.sign(6, &msg(2), &mut rng).expect("bottom 1 signs");
        assert!(key.sign(9, &msg(3), &mut rng).is_none(), "⛔ an unprepared epoch signed");
        assert!(key.advance(), "the key advances to bottom 2");
        assert_eq!(key.prepared(), 4..12);
        let c = key.sign(9, &msg(3), &mut rng).expect("bottom 2 signs after the advance");
        assert!(verify(&pk, 1, &msg(1), &a) && verify(&pk, 6, &msg(2), &b) && verify(&pk, 9, &msg(3), &c), "every vote verifies under one root");
        assert!(key.sign(2, &msg(4), &mut rng).is_none(), "⛔ an epoch of a dropped bottom was signed");
        assert!(key.sign(6, &msg(5), &mut rng).is_none(), "⛔ an epoch was signed twice across an advance");
        assert!(key.advance(), "to bottom 3");
        assert!(!key.advance(), "⛔ the key advanced past its last bottom");
        assert!(VoteKey::generate([5; 32], 5).is_none(), "⛔ an odd depth made a key");
    }

    /// ⭐ PILLAR 11 PIN (lane eco, 2026-12-06) — [`bottom_tree`] IS THE TOP TREE'S LEAF: for every bottom index of a depth-4 key, the
    /// rebuilt bottom tree has `half + 1` levels, `2^half` epoch leaves, and its root is the top tree's entry at that index; the two
    /// held at generation and the one an advance rebuilds are byte for byte the function's output. LYING — another bottom index or
    /// another seed gives another root (so the equalities are not vacuous).
    /// TWO-PARTY-REVIEWED: one key's own derivation, no second party; the signer–verifier boundary is pinned above (`verify`).
    #[test]
    fn pillar11_every_bottom_tree_roots_at_its_top_entry() {
        let mut key = VoteKey::generate([7; 32], 4).expect("a small key");
        let (h, half) = (Hashes::new(), 2usize);
        for bi in 0..1u32 << half {
            let t = bottom_tree(&h, &key.param, &key.seed, half, bi);
            assert_eq!(t.len(), half + 1, "bottom {bi}: levels");
            assert_eq!(t[0].len(), 1 << half, "bottom {bi}: one leaf an epoch");
            assert_eq!(t[half], vec![key.top[0][bi as usize]], "⛔ bottom {bi}'s root is not the top tree's entry");
        }
        assert!(key.held[0].1 == bottom_tree(&h, &key.param, &key.seed, half, 0), "held bottom 0");
        assert!(key.held[1].1 == bottom_tree(&h, &key.param, &key.seed, half, 1), "held bottom 1");
        assert!(key.advance());
        assert!(key.held[1] == (2, bottom_tree(&h, &key.param, &key.seed, half, 2)), "the advance rebuilt bottom 2");
        assert_ne!(bottom_tree(&h, &key.param, &key.seed, half, 3)[half], bottom_tree(&h, &key.param, &key.seed, half, 2)[half], "⛔ two bottoms share a root");
        let other = VoteKey::generate([8; 32], 4).expect("another key");
        assert_ne!(bottom_tree(&h, &key.param, &other.seed, half, 0)[half][0], key.top[0][0], "⛔ another seed's bottom has this key's root");
    }

    /// ⭐ RL7 PIN — THE COMMITTEE'S VOTE KEYS AS ONE ROOT: three members (two with vote keys, one without) commit to one value; each
    /// member's leaf verifies at its index under it; LYING — another weight, another key, another id, another index, a total moved, a
    /// count moved, an index past the members — each refused; a total past 2^120 builds no tree.
    #[test]
    fn rl7_the_committee_vote_keys_commit_to_one_root_and_every_lie_is_refused() {
        let k1 = VoteKey::generate([1; 32], 2).expect("a key").public();
        let k2 = VoteKey::generate([2; 32], 2).expect("a key").public();
        let members = vec![([1u8; 32], Some(k1.clone()), 2000u128), ([2u8; 32], None, 1000), ([3u8; 32], Some(k2.clone()), 3000)];
        let t = CommitteeTree::new(&members).expect("a committee");
        assert_eq!((t.total, t.count), (6000, 3));
        let (c, r) = (t.commit(), t.root());
        for (i, (id, k, w)) in members.iter().enumerate() {
            let leaf = committee_leaf(id, k.as_ref(), *w).expect("a leaf");
            assert!(verify_committee_member(&c, &r, 6000, 3, i, &leaf, &t.path(i).expect("a path")), "member {i} verifies");
        }
        let p0 = t.path(0).expect("a path");
        let good = committee_leaf(&[1u8; 32], Some(&k1), 2000).expect("a leaf");
        assert!(!verify_committee_member(&c, &r, 6000, 3, 0, &committee_leaf(&[1u8; 32], Some(&k1), 2001).expect("a leaf"), &p0), "⛔ another weight verified");
        assert!(!verify_committee_member(&c, &r, 6000, 3, 0, &committee_leaf(&[1u8; 32], Some(&k2), 2000).expect("a leaf"), &p0), "⛔ another key verified");
        assert!(!verify_committee_member(&c, &r, 6000, 3, 0, &committee_leaf(&[9u8; 32], Some(&k1), 2000).expect("a leaf"), &p0), "⛔ another id verified");
        assert!(!verify_committee_member(&c, &r, 6000, 3, 1, &good, &p0), "⛔ another index verified");
        assert!(!verify_committee_member(&c, &r, 9000, 3, 0, &good, &p0), "⛔ a moved total verified");
        assert!(!verify_committee_member(&c, &r, 6000, 4, 0, &good, &p0), "⛔ a moved count verified");
        assert!(!verify_committee_member(&c, &r, 6000, 3, 3, &good, &p0), "⛔ an index past the members verified");
        assert!(t.path(3).is_none());
        assert!(CommitteeTree::new(&[([1u8; 32], None, 1u128 << 120)]).is_none(), "⛔ a weight past 2^120 built a tree");
    }

    /// ⭐ CERT-SETTLE-HASHSIG PIN — THE ROUND: five statements locked in one round each get a lock that verifies under one vote; LYING —
    /// another statement's leaf, another index, a path sibling moved, a lock under another validator's key, a lock carried to another
    /// round's root — each refused; a round inside [`MIN_ROUND_MS`] of the previous does not close; the next round spends the next epoch;
    /// rounds keep closing across the key's preparation (a key of depth 4 closes all 16 of its rounds, then refuses: it is spent).
    #[test]
    fn cert_settle_one_vote_a_round_locks_every_statement_of_the_round() {
        let leaf = |i: u8| round_leaf(Fa4::from_u32(77), &[[i; 32], [i + 1; 32]], &[i + 2; 32], &[i + 3; 32], 1000 + u64::from(i));
        let leaves: Vec<Digest> = (0..5).map(leaf).collect();
        let mut s = RoundSigner::new(VoteKey::generate([9; 32], 4).expect("a key"), [1; 32]);
        let pk = s.public();
        let locks = s.close_round(&leaves, 1_000).expect("the round closes");
        assert_eq!(locks.len(), 5);
        for (l, lf) in locks.iter().zip(&leaves) {
            assert!(verify_round_lock(&pk, lf, l), "a statement's round lock verifies");
            assert_eq!(l.epoch, 0);
        }
        assert!(!verify_round_lock(&pk, &leaves[1], &locks[0]), "⛔ another statement's leaf verified");
        let mut bad = locks[2].clone();
        bad.index = 3;
        assert!(!verify_round_lock(&pk, &leaves[2], &bad), "⛔ another index verified");
        let mut bad = locks[2].clone();
        bad.path[0][0] += Fa4::ONE;
        assert!(!verify_round_lock(&pk, &leaves[2], &bad), "⛔ a moved round sibling verified");
        let other = RoundSigner::new(VoteKey::generate([10; 32], 4).expect("another key"), [2; 32]).public();
        assert!(!verify_round_lock(&other, &leaves[0], &locks[0]), "⛔ a lock verified under another validator's key");
        assert_ne!(round_leaf(Fa4::from_u32(78), &[[0; 32], [1; 32]], &[2; 32], &[3; 32], 1000), leaves[0], "⛔ another network's leaf is the same");
        assert!(s.close_round(&leaves[..1], 1_010).is_none(), "⛔ a round closed inside the minimum gap");
        let next = s.close_round(&[leaf(9)], 1_020).expect("the next round closes");
        assert_eq!(next[0].epoch, 1, "the next round spends the next epoch");
        let mut carried = locks[0].clone();
        carried.root = next[0].root;
        carried.vote = next[0].vote.clone();
        carried.epoch = next[0].epoch;
        assert!(!verify_round_lock(&pk, &leaves[0], &carried), "⛔ a lock carried to another round's root verified");
        let mut t = 1_040;
        let mut closed = 2;
        while s.close_round(&[leaf(3)], t).is_some() {
            closed += 1;
            t += 20;
            assert!(closed <= 16, "⛔ a key of 16 epochs closed more than 16 rounds");
        }
        assert_eq!(closed, 16, "every epoch of the key closed one round, across its preparation");
        assert!(round_tree(&[]).is_none(), "⛔ an empty round made a tree");
    }
}
