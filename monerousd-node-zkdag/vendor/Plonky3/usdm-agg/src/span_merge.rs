// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐⭐ SOLSTICE U1e-a — THE SPAN MERGE, ITS NATIVES (docs/SOLSTICE-AGGREGATE-DEEP-AUDIT-20261124.md "U1e SPEC" and "(4) RESOLVED").
//!
//! WHY: today a node follows every shard it does not custody by verifying that shard's `SpanProof` and holding that shard's state
//! (`Node::canon_shards`, `succinct_shards`): (k − held) verifications a span and O(k) state, which grows with the network. The span
//! merge replaces it with ONE proof a span whose statement names only COMBINED values:
//! `span_merge_io(G_start, G_end, E_start, E_end, H, span, k)`, where
//! - a shard's SPAN STATE ([`ShardSpanState`]) is what `apply_chain_span_proof` keeps a shard: its chain end `c`, its open epoch
//!   tree `(I, n)`, the open epoch's start `g_epoch`, and its record-leaf roots so far — held as a 5-slot FRONTIER of span subtrees
//!   (a span adds 16 consecutive leaves of the epoch's 512-leaf window tree, one 4-level subtree, so the 32 spans fold into
//!   `span_chain::WINDOW_DEPTH − 4` = 5 slots whose last root IS `window_root`): a constant, never the 512 roots;
//! - `G` is the bucket-tree combination of the k span-state digests (shard j at its own slot, so a state relabelled to another
//!   shard changes G);
//! - `E` is the COMBINED EPOCH CHAIN every carrier follows (`epoch_chain::combined_close` over every shard's close at an epoch's
//!   last span, `CombinedEpochs` natively today); it moves only at closes;
//! - `H` is the digest of the span's 16 record headers ([`RecordHead`]): every per-shard leaf input not in that shard's
//!   `SpanProof` is shared by every shard at a record (read `span_fold_ssa::span_leaves`).
//! A node then holds G and E (64 B) and its custodied shards; a span-merge proof (U1e-b) proves exactly what
//! [`verify_span_merged_native`] checks here, the reference the circuit is pinned against.
//! SCALE: G, E and H are 32 B each whatever k; a span state is c, I, n, g_epoch and 5 slots (≈ 260 B) a shard, held by its
//! custodians only. The native reference is O(k) by construction (it IS the k verifications the merge takes off a node) and runs
//! only where a merge is proven or pinned, never on a node's follow path.
//! AI RESISTANT: (a) — every value is a proven child's own statement, combined by a fixed tree.

use p3_field::PrimeCharacteristicRing;
use usdm_decider::hiding_decider::Fa4;

use crate::absence_ssa::Lanes;
use crate::span_chain::{EPOCH_FIXED_SPANS, SPAN_FIXED_RECORDS, WINDOW_DEPTH};
use crate::span_fold_ssa::{span_inputs_of, verify_span, Lockstep, SpanProof};
use crate::ssa::{comp_native, RATE};
use crate::tree_ssa::sponge_words;

/// Domain of the span-merge statement ("SPMG").
pub const SPAN_MERGE_DOMAIN: u32 = 0x5350_4d47;
/// Domain of the span's header digest ("SPHD").
pub const SPAN_HEADERS_DOMAIN: u32 = 0x5350_4844;
/// Domain of a shard's span-state digest ("SPST").
pub const SHARD_STATE_DOMAIN: u32 = 0x5350_5354;
/// The levels of one span's subtree in the epoch's window tree (16 records).
pub const SPAN_LEVELS: usize = 4;
/// The levels above the span subtrees (32 spans an epoch): the frontier's slots.
pub const EPOCH_SPAN_LEVELS: usize = WINDOW_DEPTH - SPAN_LEVELS;
const _: () = assert!(SPAN_FIXED_RECORDS == 1 << SPAN_LEVELS && EPOCH_FIXED_SPANS == 1 << EPOCH_SPAN_LEVELS);

/// One record's header binding, the values every shard's leaf at that record reads from the header (never from a shard's body).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordHead {
    /// the block's root io as its header states it
    pub root_io: Lanes,
    /// the ledger binding's length (`tree_ssa::block_root_kind`'s second input)
    pub ledger_bind: u32,
    /// the record's stated payment count
    pub payments: u32,
    /// the objects digest (objects ride shard 0; zero for every other shard's record)
    pub objects: Lanes,
    /// the block's ledger-tree io (SC8b), zero for a one-part block
    pub ledger_tree: Lanes,
    /// the block's width k
    pub parts: u32,
    /// ⭐⭐ FIN-FOLD-WINDOW-BIND — the record's certified-list digest (`span_fold_ssa::cert_list_digest`), the verifier's own from the
    /// window's carried certificates (the empty list's digest until the producer fills the list)
    pub cert_d: Lanes,
}

fn w(x: u64) -> Fa4 {
    Fa4::from_u64(x % 0x7f00_0001)
}

/// The zero lanes.
#[must_use]
pub fn zero() -> Lanes {
    [Fa4::ZERO; RATE]
}

/// The digest `H` of a span's 16 record headers. `None` unless exactly `SPAN_FIXED_RECORDS` heads.
#[must_use]
pub fn headers_digest(heads: &[RecordHead]) -> Option<Lanes> {
    if heads.len() != SPAN_FIXED_RECORDS {
        return None;
    }
    let mut words = vec![Fa4::from_u32(SPAN_HEADERS_DOMAIN)];
    for h in heads {
        words.extend_from_slice(&h.root_io);
        words.push(w(u64::from(h.ledger_bind)));
        words.push(w(u64::from(h.payments)));
        words.extend_from_slice(&h.objects);
        words.extend_from_slice(&h.ledger_tree);
        words.push(w(u64::from(h.parts)));
        words.extend_from_slice(&h.cert_d); // FIN-FOLD-WINDOW-BIND: the certified list is a head word, never a free one
    }
    Some(sponge_words(&words))
}

/// A shard's span state, as `apply_chain_span_proof` keeps it: the chain end, the open epoch tree, the open epoch's start, and the
/// open epoch's record-leaf roots as a frontier of span subtrees (`spans` of them adopted this epoch, `front[l]` the pending root of
/// level l, zero where empty).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardSpanState {
    pub c: Lanes,
    pub imt: (Lanes, u64),
    pub g_epoch: Lanes,
    pub front: [Lanes; EPOCH_SPAN_LEVELS],
    pub spans: u64,
}

/// The open epoch tree at an epoch's first span (the tree resets at each close), in its PUBLIC form (⭐⭐ SC9b,
/// `span_fold_ssa::public_state`): every state the merge and a follower hold is the public form, never `(I, n)`.
#[must_use]
pub fn empty_imt() -> (Lanes, u64) {
    let t = crate::epoch_imt::EpochImt::new();
    crate::span_fold_ssa::public_state(&(t.root(), t.count()))
}

impl ShardSpanState {
    /// A shard's state at a chain end `c` that closes an epoch (or the genesis start): the next epoch starts at `c`, nothing pending.
    #[must_use]
    pub fn at_epoch_start(c: &Lanes) -> Self {
        Self { c: *c, imt: empty_imt(), g_epoch: *c, front: [zero(); EPOCH_SPAN_LEVELS], spans: 0 }
    }

    /// ⭐ U1e-d — a shard's span state from what a node that ADOPTED its spans holds (`span_proof_tx::Succinct`): its end, its open
    /// epoch tree, its epoch start, the open epoch's adopted record-leaf roots (16 a span) and the next span. At an epoch's first
    /// span it is [`Self::at_epoch_start`] (the tree resets, nothing pending), exactly [`step_shard`]'s end at a close. `None` when
    /// the leaf roots are not 16 a span adopted this epoch.
    #[must_use]
    pub fn of_adopted(c: &Lanes, imt: &(Lanes, u64), g_epoch: &Lanes, epoch_ls: &[Lanes], next_span: u64) -> Option<Self> {
        let spans = next_span % EPOCH_FIXED_SPANS as u64;
        if spans == 0 {
            return epoch_ls.is_empty().then(|| Self::at_epoch_start(c));
        }
        if epoch_ls.len() as u64 != spans * SPAN_FIXED_RECORDS as u64 {
            return None;
        }
        let mut front = [zero(); EPOCH_SPAN_LEVELS];
        for (s, ls) in epoch_ls.chunks_exact(SPAN_FIXED_RECORDS).enumerate() {
            if push_front(&mut front, s as u64, span_subtree(ls)?).is_some() {
                return None; // a full epoch is a close, never an open state
            }
        }
        Some(Self { c: *c, imt: *imt, g_epoch: *g_epoch, front, spans })
    }

    /// The span-state DIGEST, one compression over (the chain end, sponge(domain, I, n, g_epoch, spans, the frontier)).
    #[must_use]
    pub fn digest(&self) -> Lanes {
        let mut words = vec![Fa4::from_u32(SHARD_STATE_DOMAIN), w(self.imt.1), w(self.spans)];
        words.extend_from_slice(&self.imt.0);
        words.extend_from_slice(&self.g_epoch);
        for f in &self.front {
            words.extend_from_slice(f);
        }
        comp_native(&self.c, &sponge_words(&words))
    }
}

/// One span's 16 record-leaf roots as their subtree of the window tree (`span_chain::window_root`'s own compression). `None`
/// unless exactly 16.
#[must_use]
pub fn span_subtree(ls: &[Lanes]) -> Option<Lanes> {
    if ls.len() != SPAN_FIXED_RECORDS {
        return None;
    }
    let mut cur = ls.to_vec();
    for _ in 0..SPAN_LEVELS {
        cur = cur.chunks_exact(2).map(|p| comp_native(&p[0], &p[1])).collect();
    }
    Some(cur[0])
}

/// Push the `spans`-th span subtree of an epoch onto the frontier; the window root when it completes the epoch's 32 (the frontier
/// emptied), `None` otherwise.
fn push_front(front: &mut [Lanes; EPOCH_SPAN_LEVELS], spans: u64, mut node: Lanes) -> Option<Lanes> {
    for (l, slot) in front.iter_mut().enumerate() {
        if (spans >> l) & 1 == 0 {
            *slot = node;
            return None;
        }
        node = comp_native(slot, &node);
        *slot = zero();
    }
    Some(node)
}

/// The `G` of k span states: their digests combined by the bucket tree (shard j at its own slot). `None` unless k is a power of two.
#[must_use]
pub fn combine(states: &[ShardSpanState]) -> Option<Lanes> {
    crate::span_chain::bucket_root(&states.iter().map(ShardSpanState::digest).collect::<Vec<_>>())
}

/// ⭐⭐ U1e-d3b — shard `j`'s SHARD-LEVEL siblings in `G`'s bucket tree over every shard's span state (`combine`): what a holder of
/// every state (a merger) serves a node taking custody of shard j (log₂ k digests). `None` past the shards.
#[must_use]
pub fn state_siblings(states: &[ShardSpanState], j: usize) -> Option<Vec<Lanes>> {
    crate::span_chain::shard_siblings(&states.iter().map(ShardSpanState::digest).collect::<Vec<_>>(), j)
}

/// ⭐⭐ U1e-d3b — THE CUSTODY TAKE's CHECK: does shard `j`'s span state `state` (built by the taker from that shard's own records,
/// `ShardSpanState::of_adopted`) sit at its slot of the merged `G` over `k` shards, along `siblings` (`state_siblings`)? So a node
/// takes a shard's window from any custodian and believes nothing of it on its word: a window that is not the chain's moves the
/// digest and the walk misses `G` (a second preimage of the bucket tree). AI RESISTANT (a): `G` is a chain value every node
/// adopts by the merged proof; this is arithmetic on it. SCALE: log₂ k siblings and one walk, whatever the width.
#[must_use]
pub fn state_takes(g: &Lanes, k: usize, j: usize, state: &ShardSpanState, siblings: &[Lanes]) -> bool {
    let Some(runs) = k.is_power_of_two().then(|| crate::span_chain::BUCKET_DEPTH - k.trailing_zeros() as usize).filter(|_| j < k) else { return false };
    let d = state.digest();
    match crate::span_chain::bucket_path_of_shard(&d, k, siblings) {
        Some(path) => crate::span_chain::bucket_walk(&d, j << runs, &path) == *g,
        None => false,
    }
}

/// The span-merge statement.
#[must_use]
///
/// ⭐⭐ SC9b/SC9-EPOCH-FEES — `fees`: at an epoch's last span the epoch's PAYING count summed over every shard (each shard's proven
/// `SpanProof::w_close`, summed in circuit down the tree), zero at any other span. The one protocol-wide number an epoch the pools
/// are credited from; no shard's own count and no block's is stated anywhere. Its sum never wraps: each `w_close` is a proven count
/// of an epoch's parts (≤ `PARTS_CEILING` = 2^24 a shard) and a width is ≤ 2^6 shards, 2^30 < p.
pub fn span_merge_io(g_start: &Lanes, g_end: &Lanes, e_start: &Lanes, e_end: &Lanes, h: &Lanes, span: u64, k: usize, fees: u64) -> Lanes {
    let mut words = vec![Fa4::from_u32(SPAN_MERGE_DOMAIN), w(k as u64), w(span)];
    for x in [g_start, g_end, e_start, e_end, h] {
        words.extend_from_slice(x);
    }
    words.push(w(fees));
    sponge_words(&words)
}

/// One shard's header-derived inputs to `verify_span` (`apply_chain_span_proof`'s own derivation from the span's heads and that
/// shard's part of each record).
#[derive(Clone, Debug)]
pub struct ShardHeads {
    pub counts: Vec<usize>,
    pub ledger_binds: Vec<usize>,
    pub root_ios: Vec<Lanes>,
    pub obj_ds: Vec<Lanes>,
    /// FIN-FOLD-WINDOW-BIND: each record's certified-list digest (`span_fold_ssa::cert_list_digest`), from the window's certificates
    pub cert_ds: Vec<Lanes>,
    pub shapes: Vec<(usize, usize)>,
    pub lockstep: Vec<Lockstep>,
}

/// ⭐ ONE SHARD'S SPAN STEP, exactly `apply_chain_span_proof`'s: the epoch tree resets at an epoch's first span, the proof is
/// verified against the shard's held end and its heads, its 16 record-leaf roots join the frontier, and at an epoch's last span
/// the shard closes (`epoch_chain::close_single`) and the next epoch starts at the close. Returns the new state and, at a close,
/// the shard's close parts `(I_end, W, c'')` the combined epoch chain absorbs.
#[must_use]
pub fn step_shard(s: &ShardSpanState, span: u64, sp: &SpanProof, heads: &ShardHeads) -> Option<(ShardSpanState, Option<(Lanes, Lanes, Lanes)>)> {
    let es = EPOCH_FIXED_SPANS as u64;
    let opens = span % es == 0;
    if sp.span != span || (opens != (s.spans == 0)) || s.spans != span % es {
        return None;
    }
    let imt = if opens { empty_imt() } else { s.imt };
    let (c_span, (i_end, n_end)) = verify_span(&(s.c, imt), sp, &heads.counts, &heads.ledger_binds, &heads.root_ios, &heads.obj_ds, &heads.cert_ds, &heads.shapes, &heads.lockstep)?;
    let (ins, _) = span_inputs_of(sp)?;
    let sub = span_subtree(&ins.iter().map(|(l, _)| *l).collect::<Vec<_>>())?;
    let mut front = s.front;
    let full = push_front(&mut front, s.spans, sub);
    if span % es == es - 1 {
        // ⭐⭐ SC9b: the chain states the tree in public form; the epoch tree's ROOT is the one the epoch close states (bound in
        // the proof by `epoch_close_io`)
        let _ = (i_end, n_end);
        let i_root: Lanes = core::array::from_fn(|l| Fa4::from_u32(sp.i_close[l]));
        let w_root = full?;
        let c_end = crate::epoch_chain::close_single(&s.g_epoch, &i_root, &w_root, &c_span, span / es);
        Some((ShardSpanState::at_epoch_start(&c_end), Some((i_root, w_root, c_span))))
    } else {
        Some((ShardSpanState { c: c_span, imt: (i_end, n_end), g_epoch: s.g_epoch, front, spans: s.spans + 1 }, None))
    }
}

/// ⭐ THE NATIVE REFERENCE of the span merge: the k shard proofs of one span stepped from the k states `g_start` combines, each proof
/// of `span` and of its own shard (`SpanProof::shard`), the combined end `G_end` and, at an epoch's last span, the combined epoch
/// chain stepped over every shard's close (`epoch_chain::combined_close`, the carriers' chain) from `e_start`. `None` on any failure
/// (a missing or relabelled shard, another span, a proof that does not verify, states `g_start` does not name). What a span-merge
/// proof proves in circuit (U1e-b), pinned against this.
#[must_use]
pub fn verify_span_merged_native(g_start: &Lanes, e_start: &Lanes, span: u64, states: &[ShardSpanState], proofs: &[SpanProof], heads: &[ShardHeads]) -> Option<(Lanes, Lanes, u64)> {
    let k = proofs.len();
    if k == 0 || !k.is_power_of_two() || states.len() != k || heads.len() != k || combine(states)? != *g_start {
        return None;
    }
    let mut next = Vec::with_capacity(k);
    let mut closes = Vec::with_capacity(k);
    for (j, ((s, sp), h)) in states.iter().zip(proofs).zip(heads).enumerate() {
        if sp.shard as usize != j {
            return None;
        }
        let (n, close) = step_shard(s, span, sp, h)?;
        next.push(n);
        closes.extend(close);
    }
    let es = EPOCH_FIXED_SPANS as u64;
    let closing = span % es == es - 1;
    let e_end = if closing {
        if closes.len() != k {
            return None;
        }
        crate::epoch_chain::combined_close(e_start, &closes, span / es)?
    } else {
        *e_start
    };
    // ⭐⭐ SC9-EPOCH-FEES: the epoch's paying count, every shard's proven close summed (zero at any other span)
    let fees = if closing { proofs.iter().try_fold(0u64, |a, sp| a.checked_add(sp.w_close))? } else { 0 };
    Some((combine(&next)?, e_end, fees))
}

// ───────────────────────────── U1e-b: the span merge in circuit, its gadgets (each pinned against its native above) ─────────────

use crate::ssa::{Addr, Builder};

/// A digest's eight lanes in circuit.
pub type DigestAddrs = [Addr; RATE];

/// ONE compression in circuit, `comp_native(left, right)` (the walk gadget at a constant index 0: `left` on the left).
pub fn emit_comp(b: &mut Builder, left: DigestAddrs, right: DigestAddrs) -> DigestAddrs {
    b.comp(left, right, crate::ssa::ZERO, crate::ssa::ONE, Fa4::ONE, None).0
}

/// A shard span state's words in circuit, loaded as the merge's witness (each bound by the digest it feeds).
#[derive(Clone, Debug)]
pub struct StateAddrs {
    pub c: DigestAddrs,
    pub imt_root: DigestAddrs,
    pub imt_n: Addr,
    pub g_epoch: DigestAddrs,
    pub front: [DigestAddrs; EPOCH_SPAN_LEVELS],
    pub spans: Addr,
}

fn arr8(v: &[Addr]) -> DigestAddrs {
    v[..RATE].try_into().expect("eight lanes")
}

/// Load a shard span state as witness (zeros in a statement-only build).
pub fn load_state(b: &mut Builder, s: Option<&ShardSpanState>) -> StateAddrs {
    let z = zero();
    let d = |b: &mut Builder, x: Option<&Lanes>| arr8(&b.load(x.unwrap_or(&z)));
    let c = d(b, s.map(|s| &s.c));
    let imt_root = d(b, s.map(|s| &s.imt.0));
    let imt_n = b.load(&[s.map_or(Fa4::ZERO, |s| w(s.imt.1))])[0];
    let g_epoch = d(b, s.map(|s| &s.g_epoch));
    let front = core::array::from_fn(|l| d(b, s.map(|s| &s.front[l])));
    let spans = b.load(&[s.map_or(Fa4::ZERO, |s| w(s.spans))])[0];
    StateAddrs { c, imt_root, imt_n, g_epoch, front, spans }
}

/// [`ShardSpanState::digest`] in circuit.
pub fn emit_state_digest(b: &mut Builder, s: &StateAddrs) -> DigestAddrs {
    let dom = b.konst(Fa4::from_u32(SHARD_STATE_DOMAIN));
    let mut words = vec![dom, s.imt_n, s.spans];
    words.extend_from_slice(&s.imt_root);
    words.extend_from_slice(&s.g_epoch);
    for f in &s.front {
        words.extend_from_slice(f);
    }
    let sp = crate::tree_ssa::sponge_addrs(b, &words);
    emit_comp(b, s.c, sp)
}

/// [`crate::span_chain::bucket_root`] in circuit over k digests (k a power of two): each self-merged `BUCKET_DEPTH − log k` times,
/// then the binary tree. `None` unless k is a power of two within the tree.
pub fn emit_bucket_root(b: &mut Builder, vals: &[DigestAddrs]) -> Option<DigestAddrs> {
    let k = vals.len();
    if k == 0 || !k.is_power_of_two() || k > 1 << crate::span_chain::BUCKET_DEPTH {
        return None;
    }
    let runs = crate::span_chain::BUCKET_DEPTH - k.trailing_zeros() as usize;
    let mut level: Vec<DigestAddrs> = vals
        .iter()
        .map(|v| {
            let mut x = *v;
            for _ in 0..runs {
                x = emit_comp(b, x, x);
            }
            x
        })
        .collect();
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|p| emit_comp(b, p[0], p[1])).collect();
    }
    level.pop()
}

/// [`span_subtree`] in circuit (16 record-leaf roots, 4 levels).
pub fn emit_span_subtree(b: &mut Builder, ls: &[DigestAddrs]) -> Option<DigestAddrs> {
    if ls.len() != SPAN_FIXED_RECORDS {
        return None;
    }
    let mut cur = ls.to_vec();
    for _ in 0..SPAN_LEVELS {
        cur = cur.chunks_exact(2).map(|p| emit_comp(b, p[0], p[1])).collect();
    }
    cur.pop()
}

/// The frontier push in circuit at a span position `spans` the program is built for (`span mod 32`, a shape parameter): the slots
/// it fills are fixed by `spans`' bits, exactly [`push_front`]'s control flow. Returns the new frontier and, at the epoch's last
/// span, the window root.
pub fn emit_push_front(b: &mut Builder, front: &[DigestAddrs; EPOCH_SPAN_LEVELS], spans: u64, node: DigestAddrs) -> ([DigestAddrs; EPOCH_SPAN_LEVELS], Option<DigestAddrs>) {
    let zero_d: DigestAddrs = [crate::ssa::ZERO; RATE];
    let mut out = *front;
    let mut carry = node;
    for l in 0..EPOCH_SPAN_LEVELS {
        if (spans >> l) & 1 == 0 {
            out[l] = carry;
            return (out, None);
        }
        carry = emit_comp(b, front[l], carry);
        out[l] = zero_d;
    }
    (out, Some(carry))
}

/// One record's leaf-io inputs in circuit: its chain points (C, (I, n)) before and after, its root slot, objects digest and tag
/// digest, its `end_aux(index)` and the span's `epoch_lanes(span)` (loaded words a statement binds), and its siblings.
pub struct RecordIoAddrs<'a> {
    pub c0: DigestAddrs,
    pub i0: DigestAddrs,
    pub n0: Addr,
    pub c1: DigestAddrs,
    pub i1: DigestAddrs,
    pub n1: Addr,
    pub slot: DigestAddrs,
    pub obj_d: DigestAddrs,
    /// FIN-FOLD-WINDOW-BIND: the record's certified-list digest (a head word, bound by H)
    pub cert_d: DigestAddrs,
    pub t: DigestAddrs,
    pub end_aux: DigestAddrs,
    pub epoch_lanes: DigestAddrs,
    pub siblings: &'a [DigestAddrs],
}

/// [`crate::span_fold_ssa::block_fold_io`] in circuit (the same word order).
pub fn emit_block_fold_io(b: &mut Builder, r: &RecordIoAddrs<'_>) -> DigestAddrs {
    let mut wv: Vec<Addr> = Vec::with_capacity(12 * RATE);
    wv.extend_from_slice(&r.c0);
    wv.extend_from_slice(&r.c1);
    wv.extend_from_slice(&r.i0);
    wv.push(r.n0);
    wv.extend_from_slice(&r.i1);
    wv.push(r.n1);
    wv.extend_from_slice(&r.slot);
    wv.extend_from_slice(&r.obj_d);
    wv.extend_from_slice(&r.cert_d);
    wv.extend_from_slice(&r.t);
    wv.extend_from_slice(&r.end_aux);
    wv.extend_from_slice(&r.epoch_lanes);
    for s in r.siblings {
        wv.extend_from_slice(s);
    }
    crate::tree_ssa::sponge_addrs(b, &wv)
}

/// [`crate::span_fold_ssa::span_close_io`] in circuit (`span_aux` a loaded word the statement binds).
pub fn emit_span_close_io(b: &mut Builder, c16: &DigestAddrs, c_end: &DigestAddrs, ts: &[DigestAddrs], span_aux: &DigestAddrs) -> DigestAddrs {
    let mut wv: Vec<Addr> = Vec::with_capacity((ts.len() + 3) * RATE);
    wv.extend_from_slice(c16);
    wv.extend_from_slice(c_end);
    for t in ts {
        wv.extend_from_slice(t);
    }
    wv.extend_from_slice(span_aux);
    crate::tree_ssa::sponge_addrs(b, &wv)
}

// A span tree merges `tree_ssa::FAN_IN` = 2 at a time (`prove_span`), and a merge of one or two children hashes ONE payout opening
// (`pay_slots`), so a span tree merge's io is `merge_io` with one zero opening — the tie below breaks the build if either moves.
const _: () = assert!(crate::tree_ssa::FAN_IN == 2 && crate::tree_ssa::pay_slots(1) == 1 && crate::tree_ssa::pay_slots(2) == 1);

/// [`crate::tree_ssa::merge_io`] in circuit for a span tree's merge (no payout: the zero opening), the children in order.
pub fn emit_merge_io(b: &mut Builder, child_ios: &[DigestAddrs]) -> DigestAddrs {
    let mut wv: Vec<Addr> = child_ios.iter().flat_map(|d| d.iter().copied()).collect();
    wv.extend_from_slice(&[crate::ssa::ZERO; RATE]);
    crate::tree_ssa::sponge_addrs(b, &wv)
}

/// `merge_io(children, payout)` in circuit with a chosen payout opening (the SC8b recombination's paid merges).
pub fn emit_merge_io_paid(b: &mut Builder, child_ios: &[DigestAddrs], payout: &DigestAddrs) -> DigestAddrs {
    let mut wv: Vec<Addr> = child_ios.iter().flat_map(|d| d.iter().copied()).collect();
    wv.extend_from_slice(payout);
    crate::tree_ssa::sponge_addrs(b, &wv)
}

/// One step of a part's recombination path in circuit (`span_fold_ssa::PathStep`): the sibling (`None` at an odd tail), whether the
/// part's node is the right child (a public shape, `path_shape(j, k)`), and the step's payout opening.
#[derive(Clone, Copy, Debug)]
pub struct PathStepAddrs {
    pub sibling: Option<DigestAddrs>,
    pub right: bool,
    pub payout: DigestAddrs,
}

/// [`crate::span_fold_ssa::recombine_along`] in circuit: the root io recombined from one part along its path, then the ledger merge.
pub fn emit_recombine_along(b: &mut Builder, part_io: &DigestAddrs, steps: &[PathStepAddrs], ledger_io: &DigestAddrs, top: &DigestAddrs) -> DigestAddrs {
    let zero_d: DigestAddrs = [crate::ssa::ZERO; RATE];
    let mut cur = *part_io;
    for s in steps {
        cur = match s.sibling {
            Some(sb) if s.right => emit_merge_io_paid(b, &[sb, cur], &s.payout),
            Some(sb) => emit_merge_io_paid(b, &[cur, sb], &s.payout),
            None => emit_merge_io_paid(b, &[cur], &zero_d),
        };
    }
    emit_merge_io_paid(b, &[cur, *ledger_io], top)
}

/// The forms of a record a span merge's child may hold, from its header-derived shape alone (`span_fold_ssa::span_leaves`' roles):
/// a whole block, a lockstep part below its block's last (tied to the header's root io along its SC8b path), or a lockstep LAST part
/// in path form. Any other form (D5's consecutive parts, a lockstep part with no path) has no span merge: a sharded chain's blocks are
/// lockstep and carry paths under the parts root (SC8b), and a form a merge cannot state is refused, never guessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordForm {
    Whole,
    PartBelow,
    LastPath,
}

/// A record's form from its shape, its lockstep context and whether the proof carries paths (`None`: no merge form).
#[must_use]
pub fn record_form(shape: (usize, usize), lock: &Lockstep, has_paths: bool) -> Option<RecordForm> {
    let role = crate::span_fold_ssa::part_role(shape);
    match role {
        0 => Some(RecordForm::Whole),
        1 if lock.is_some() && has_paths => Some(RecordForm::PartBelow),
        r if r >= 2 && lock.is_some() && has_paths && shape.0 + 1 == shape.1 => Some(RecordForm::LastPath),
        _ => None,
    }
}

/// ⭐ U1e-b — THE LEAF IOS OF A CHILD SPAN ROOT, natively, in the order `prove_span` lays them (each record's block root before its
/// fold where it carries one, the close last): exactly `span_fold_ssa::span_leaves`' ios for the merge forms ([`record_form`]),
/// including its SC8b tie (a part below the last recombines along its path to the header's root io). `None` on any other form or
/// a check that does not hold. The in-circuit twin is [`emit_span_root_io`].
#[must_use]
pub fn span_leaf_ios(sp: &SpanProof, heads: &ShardHeads) -> Option<Vec<Lanes>> {
    use crate::span_fold_ssa::{block_fold_io, path_shape, recombine_along, span_close_io, PathStep};
    let n_rec = SPAN_FIXED_RECORDS;
    if sp.chain.len() != n_rec + 1 || sp.ts.len() != n_rec || heads.counts.len() != n_rec || heads.root_ios.len() != n_rec || heads.obj_ds.len() != n_rec || heads.shapes.len() != n_rec || heads.lockstep.len() != n_rec {
        return None;
    }
    let lanes = |u: &[u32; RATE]| -> Lanes { core::array::from_fn(|i| Fa4::from_u32(u[i])) };
    let st = |i: usize| (lanes(&sp.chain[i].0), (lanes(&sp.chain[i].1 .0), sp.chain[i].1 .1));
    let part_d = |r: usize| sp.parts.get(r).map_or(zero(), lanes);
    let has_paths = !sp.paths.is_empty();
    let mut out = Vec::with_capacity(2 * n_rec + 1);
    for r in 0..n_rec {
        let (c0, b0) = st(r);
        let (c1, b1) = st(r + 1);
        let form = record_form(heads.shapes[r], &heads.lockstep[r], has_paths)?;
        if form != RecordForm::PartBelow && part_d(r) != zero() {
            return None;
        }
        let (slot, siblings): (Lanes, Vec<Lanes>) = match form {
            RecordForm::Whole => {
                if heads.counts[r] > 0 {
                    out.push(heads.root_ios[r]);
                } else if heads.root_ios[r] != zero() {
                    return None;
                }
                (heads.root_ios[r], Vec::new())
            }
            RecordForm::PartBelow => {
                let (j, k) = heads.shapes[r];
                let (ios, _, lio) = heads.lockstep[r].as_ref()?;
                if heads.counts[r] == 0 || (!ios.is_empty() && (ios.len() != k || ios[j] != part_d(r))) {
                    return None;
                }
                let path = sp.paths.get(r)?;
                let shape = path_shape(j, k);
                if path.sibs.len() != shape.iter().filter(|s| s.0).count() || path.pays.len() != path.sibs.len() {
                    return None;
                }
                let mut it = path.sibs.iter().zip(&path.pays);
                let steps: Vec<PathStep> = shape
                    .iter()
                    .map(|&(full, right)| match full {
                        true => it.next().map(|(sb, py)| PathStep { sibling: Some(lanes(sb)), right, payout: lanes(py) }),
                        false => Some(PathStep { sibling: None, right, payout: zero() }),
                    })
                    .collect::<Option<_>>()?;
                if recombine_along(&part_d(r), &steps, &(*lio)?, &lanes(&path.top)) != heads.root_ios[r] {
                    return None;
                }
                (part_d(r), Vec::new())
            }
            RecordForm::LastPath => {
                out.push(heads.root_ios[r]);
                (heads.root_ios[r], sp.paths.get(r)?.sibs.iter().map(lanes).collect())
            }
        };
        let index = sp.span * n_rec as u64 + r as u64;
        out.push(block_fold_io(&c0, &c1, &b0, &b1, &slot, &heads.obj_ds[r], &heads.cert_ds[r], &lanes(&sp.ts[r]), index, sp.span, &siblings));
    }
    let ts: Vec<Lanes> = sp.ts.iter().map(lanes).collect();
    // ⭐⭐ SC9b: an epoch's close states its end state in public form, the epoch tree's root and the paying count
    if crate::span_fold_ssa::closes_epoch(sp.span) {
        out.push(crate::span_fold_ssa::epoch_close_io(&st(n_rec).0, &lanes(&sp.c_end), &ts, sp.span, &st(n_rec).1 .0, &lanes(&sp.i_close), sp.w_close));
    } else {
        out.push(span_close_io(&st(n_rec).0, &lanes(&sp.c_end), &ts, sp.span));
    }
    Some(out)
}

/// The root io of a span tree over its leaf ios (`tree_ssa::merged_kind_io`'s io: `FAN_IN` = 2 at a time, the zero opening).
#[must_use]
pub fn span_tree_io(leaves: &[Lanes]) -> Option<Lanes> {
    let mut level = leaves.to_vec();
    if level.is_empty() {
        return None;
    }
    while level.len() > 1 {
        level = level.chunks(crate::tree_ssa::FAN_IN).map(|c| crate::tree_ssa::merge_io(c, &zero())).collect();
    }
    level.pop()
}

/// A child span root's witness in circuit: its chain points, tag digests, part ios, paths and end, loaded (zeros in a statement-only
/// build), and the header words of its 16 records (shared with every shard: the statement's H binds them).
pub struct SpanChildAddrs {
    pub chain: Vec<(DigestAddrs, DigestAddrs, Addr)>,
    pub ts: Vec<DigestAddrs>,
    pub parts: Vec<DigestAddrs>,
    /// per record: the path's full-step siblings and payouts, and its top (empty for a record without a path)
    pub paths: Vec<(Vec<DigestAddrs>, Vec<DigestAddrs>, DigestAddrs)>,
    pub c_end: DigestAddrs,
    /// ⭐⭐ SC9b: the epoch close's stated root and paying count (zero at any other span; bound by the close's statement)
    pub i_close: DigestAddrs,
    pub w_close: Addr,
}

/// Load a child span proof's witness. The SHAPE (paths' lengths) comes from `path_shape` of each record's header shape, so a
/// statement-only build lays the same rows as a proving one.
pub fn load_span_child(b: &mut Builder, sp: Option<&SpanProof>, heads: &ShardHeads) -> SpanChildAddrs {
    let lanes = |u: &[u32; RATE]| -> Lanes { core::array::from_fn(|i| Fa4::from_u32(u[i])) };
    let z = zero();
    let n_rec = SPAN_FIXED_RECORDS;
    let mut d = |b: &mut Builder, x: Option<Lanes>| arr8(&b.load(&x.unwrap_or(z)));
    let chain = (0..=n_rec)
        .map(|i| {
            let e = sp.and_then(|s| s.chain.get(i));
            let c = d(b, e.map(|e| lanes(&e.0)));
            let ir = d(b, e.map(|e| lanes(&e.1 .0)));
            let n = b.load(&[e.map_or(Fa4::ZERO, |e| w(e.1 .1))])[0];
            (c, ir, n)
        })
        .collect();
    let ts = (0..n_rec).map(|r| d(b, sp.and_then(|s| s.ts.get(r)).map(lanes))).collect();
    let parts = (0..n_rec).map(|r| d(b, sp.and_then(|s| s.parts.get(r)).map(lanes))).collect();
    let paths = (0..n_rec)
        .map(|r| {
            let (j, k) = heads.shapes[r];
            let full = crate::span_fold_ssa::path_shape(j, k).iter().filter(|s| s.0).count();
            let p = sp.and_then(|s| s.paths.get(r));
            let has = heads.lockstep[r].is_some() && k > 1;
            let n = if has { full } else { 0 };
            let sibs = (0..n).map(|i| d(b, p.and_then(|p| p.sibs.get(i)).map(lanes))).collect();
            let pays = (0..n).map(|i| d(b, p.and_then(|p| p.pays.get(i)).map(lanes))).collect();
            let top = d(b, p.map(|p| lanes(&p.top)));
            (sibs, pays, top)
        })
        .collect();
    let c_end = d(b, sp.map(|s| lanes(&s.c_end)));
    let i_close = d(b, sp.map(|s| lanes(&s.i_close)));
    let w_close = b.load(&[sp.map_or(Fa4::ZERO, |s| w(s.w_close))])[0];
    SpanChildAddrs { chain, ts, parts, paths, c_end, i_close, w_close }
}

/// The header and span words a child's leaf ios read, loaded once a merge (shared by every child; the statement binds them).
pub struct SpanWordsAddrs {
    pub root_ios: Vec<DigestAddrs>,
    pub obj_ds: Vec<DigestAddrs>,
    /// FIN-FOLD-WINDOW-BIND: every record's certified-list digest (every shard's record reads it)
    pub cert_ds: Vec<DigestAddrs>,
    pub ledger_trees: Vec<DigestAddrs>,
    pub end_aux: Vec<DigestAddrs>,
    pub epoch_lanes: DigestAddrs,
    pub span_aux: DigestAddrs,
    /// ⭐⭐ SC9b: the span is an epoch's last (its children's closes are epoch closes)
    pub closes_epoch: bool,
}

/// ⭐ U1e-b — [`span_leaf_ios`] and [`span_tree_io`] in circuit: a child span root's io recomputed from its witness and the span's
/// header words, its SC8b ties asserted (a part below its block's last recombines along its path to the header's root io). `None`
/// on a record form a merge has no statement for.
pub fn emit_span_root_io(b: &mut Builder, kid: &SpanChildAddrs, words: &SpanWordsAddrs, heads: &ShardHeads, has_paths: bool) -> Option<DigestAddrs> {
    let n_rec = SPAN_FIXED_RECORDS;
    let mut leaves: Vec<DigestAddrs> = Vec::with_capacity(2 * n_rec + 1);
    for r in 0..n_rec {
        let form = record_form(heads.shapes[r], &heads.lockstep[r], has_paths)?;
        let (c0, i0, n0) = kid.chain[r];
        let (c1, i1, n1) = kid.chain[r + 1];
        let zero_d: DigestAddrs = [crate::ssa::ZERO; RATE];
        if form != RecordForm::PartBelow {
            for l in 0..RATE {
                b.assert_eq(crate::ssa::Ext([kid.parts[r][l], crate::ssa::ZERO, crate::ssa::ZERO, crate::ssa::ZERO]), crate::ssa::Ext::ZERO);
            }
        }
        let (slot, siblings): (DigestAddrs, Vec<DigestAddrs>) = match form {
            RecordForm::Whole => {
                if heads.counts[r] > 0 {
                    leaves.push(words.root_ios[r]);
                }
                (words.root_ios[r], Vec::new())
            }
            RecordForm::PartBelow => {
                let (j, k) = heads.shapes[r];
                if heads.counts[r] == 0 {
                    return None;
                }
                let (sibs, pays, top) = &kid.paths[r];
                let shape = crate::span_fold_ssa::path_shape(j, k);
                let mut it = sibs.iter().zip(pays);
                let steps: Vec<PathStepAddrs> = shape
                    .iter()
                    .map(|&(full, right)| match full {
                        true => it.next().map(|(sb, py)| PathStepAddrs { sibling: Some(*sb), right, payout: *py }),
                        false => Some(PathStepAddrs { sibling: None, right, payout: zero_d }),
                    })
                    .collect::<Option<_>>()?;
                let got = emit_recombine_along(b, &kid.parts[r], &steps, &words.ledger_trees[r], top);
                for l in 0..RATE {
                    b.assert_eq(
                        crate::ssa::Ext([got[l], crate::ssa::ZERO, crate::ssa::ZERO, crate::ssa::ZERO]),
                        crate::ssa::Ext([words.root_ios[r][l], crate::ssa::ZERO, crate::ssa::ZERO, crate::ssa::ZERO]),
                    );
                }
                (kid.parts[r], Vec::new())
            }
            RecordForm::LastPath => {
                leaves.push(words.root_ios[r]);
                (words.root_ios[r], kid.paths[r].0.clone())
            }
        };
        let rec = RecordIoAddrs {
            c0,
            i0,
            n0,
            c1,
            i1,
            n1,
            slot,
            obj_d: words.obj_ds[r],
            cert_d: words.cert_ds[r],
            t: kid.ts[r],
            end_aux: words.end_aux[r],
            epoch_lanes: words.epoch_lanes,
            siblings: &siblings,
        };
        leaves.push(emit_block_fold_io(b, &rec));
    }
    let c16 = kid.chain[n_rec].0;
    if words.closes_epoch {
        // ⭐⭐ SC9b: `span_fold_ssa::epoch_close_io` in circuit — the close's words, the end state (public form), the root, the count
        let mut wv: Vec<Addr> = Vec::with_capacity((kid.ts.len() + 5) * RATE + 1);
        wv.extend_from_slice(&c16);
        wv.extend_from_slice(&kid.c_end);
        for t in &kid.ts {
            wv.extend_from_slice(t);
        }
        wv.extend_from_slice(&words.span_aux);
        wv.extend_from_slice(&kid.chain[n_rec].1);
        wv.extend_from_slice(&kid.i_close);
        wv.push(kid.w_close);
        leaves.push(crate::tree_ssa::sponge_addrs(b, &wv));
    } else {
        leaves.push(emit_span_close_io(b, &c16, &kid.c_end, &kid.ts, &words.span_aux));
    }
    while leaves.len() > 1 {
        leaves = leaves.chunks(crate::tree_ssa::FAN_IN).map(|c| emit_merge_io(b, c)).collect();
    }
    leaves.pop()
}

/// [`crate::span_chain::record_step_of`] in circuit (`end_aux(index)` a loaded word the statement binds).
pub fn emit_record_step(b: &mut Builder, c: &DigestAddrs, l: &DigestAddrs, t: &DigestAddrs, end_aux: &DigestAddrs) -> DigestAddrs {
    let wv: Vec<Addr> = c.iter().chain(l).chain(t).chain(end_aux).copied().collect();
    crate::tree_ssa::sponge_addrs(b, &wv)
}

/// [`crate::span_chain::span_step_of`] in circuit (`span_aux(span)` a loaded word the statement binds).
pub fn emit_span_step(b: &mut Builder, c: &DigestAddrs, s: &DigestAddrs, span_aux: &DigestAddrs) -> DigestAddrs {
    let wv: Vec<Addr> = c.iter().chain(s).chain(span_aux).copied().collect();
    crate::tree_ssa::sponge_addrs(b, &wv)
}

/// [`crate::span_chain::combine_tags`] in circuit over k digests (one: itself; a power of two: the header over their bucket root).
pub fn emit_combine_tags(b: &mut Builder, ts: &[DigestAddrs]) -> Option<DigestAddrs> {
    match ts.len() {
        0 => None,
        1 => Some(ts[0]),
        k if !k.is_power_of_two() => None,
        k => {
            let root = emit_bucket_root(b, ts)?;
            let hd = emit_tags_header(b, k);
            Some(emit_comp(b, hd, root))
        }
    }
}

/// ⭐⭐ U1e-h — [`crate::span_chain::tags_header`] in circuit: a constant of the width, loaded as constants.
pub fn emit_tags_header(b: &mut Builder, k: usize) -> DigestAddrs {
    let hv = crate::span_chain::tags_header(k);
    core::array::from_fn(|l| b.konst(hv[l]))
}

/// [`crate::epoch_chain::epoch_step_of`] in circuit (`epoch_aux(epoch)` a loaded word the statement binds).
pub fn emit_epoch_step(b: &mut Builder, g: &DigestAddrs, e_root: &DigestAddrs, w_root: &DigestAddrs, c_pre: &DigestAddrs, epoch_aux: &DigestAddrs) -> DigestAddrs {
    let wv: Vec<Addr> = g.iter().chain(e_root).chain(w_root).chain(c_pre).chain(epoch_aux).copied().collect();
    crate::tree_ssa::sponge_addrs(b, &wv)
}

/// [`crate::epoch_chain::combined_close`] in circuit: the epoch step over the closes' bucket roots (I_end, W) and combined c''.
pub fn emit_combined_close(b: &mut Builder, g: &DigestAddrs, closes: &[(DigestAddrs, DigestAddrs, DigestAddrs)], epoch_aux: &DigestAddrs) -> Option<DigestAddrs> {
    let ie = emit_bucket_root(b, &closes.iter().map(|x| x.0).collect::<Vec<_>>())?;
    let wr = emit_bucket_root(b, &closes.iter().map(|x| x.1).collect::<Vec<_>>())?;
    let cp = emit_combine_tags(b, &closes.iter().map(|x| x.2).collect::<Vec<_>>())?;
    Some(emit_epoch_step(b, g, &ie, &wr, &cp, epoch_aux))
}

// ───────────────────────────── U1e-c: subtrees of shards (the merge-of-merges' values) ─────────────────────────────


/// ⭐ U1e-c — the bucket-tree SUBTREE root over a group of `vals` (a power of two, consecutive shards) of a span over `k_total` shards:
/// each leaf self-merged the tree's runs at `k_total` (`BUCKET_DEPTH − log k_total`), then the group's own levels. Pairing two
/// adjacent subtrees' roots by one compression gives their parent's — at the whole group of `k_total` it IS `bucket_root`.
#[must_use]
pub fn bucket_subtree(vals: &[Lanes], k_total: usize) -> Option<Lanes> {
    let g = vals.len();
    if g == 0 || !g.is_power_of_two() || !k_total.is_power_of_two() || g > k_total || k_total > 1 << crate::span_chain::BUCKET_DEPTH {
        return None;
    }
    let runs = crate::span_chain::BUCKET_DEPTH - k_total.trailing_zeros() as usize;
    let mut level: Vec<Lanes> = vals.iter().map(|v| (0..runs).fold(*v, |x, _| comp_native(&x, &x))).collect();
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|p| comp_native(&p[0], &p[1])).collect();
    }
    level.pop()
}

/// ⭐ U1e-c — what a GROUP of consecutive shards states to its parent: the subtree roots of its start and end span-state digests and,
/// at a closing span, of its closes' `I_end`, `W` and (⭐⭐ U1e-h) c'' — each the same bucket-tree subtree, so every group and node
/// of the tree is its own job at every span (the closes' roots zero at a non-closing span).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubValues {
    pub gs: Lanes,
    pub ge: Lanes,
    pub ie: Lanes,
    pub we: Lanes,
    pub ce: Lanes,
    /// ⭐⭐ SC9b — at a closing span, the group's shards' epoch PAYING counts summed (`SpanProof::w_close`; zero at any other span):
    /// the root states the protocol's one total an epoch, no shard's own
    pub fw: Fa4,
}

/// Domain of a group's statement ("SPSB").
pub const SPAN_SUB_DOMAIN: u32 = 0x5350_5342;

/// ⭐ U1e-c — a group's values natively, from its shards' start and end states and (at a closing span) their closes.
#[must_use]
pub fn group_values(k_total: usize, starts: &[ShardSpanState], ends: &[ShardSpanState], closes: &[(Lanes, Lanes, Lanes)], fw: u64) -> Option<SubValues> {
    let gs = bucket_subtree(&starts.iter().map(ShardSpanState::digest).collect::<Vec<_>>(), k_total)?;
    let ge = bucket_subtree(&ends.iter().map(ShardSpanState::digest).collect::<Vec<_>>(), k_total)?;
    if closes.is_empty() {
        return Some(SubValues { gs, ge, ie: zero(), we: zero(), ce: zero(), fw: w(fw) });
    }
    if closes.len() != starts.len() {
        return None;
    }
    let ie = bucket_subtree(&closes.iter().map(|c| c.0).collect::<Vec<_>>(), k_total)?;
    let we = bucket_subtree(&closes.iter().map(|c| c.1).collect::<Vec<_>>(), k_total)?;
    let ce = bucket_subtree(&closes.iter().map(|c| c.2).collect::<Vec<_>>(), k_total)?;
    Some(SubValues { gs, ge, ie, we, ce, fw: w(fw) })
}

/// ⭐ U1e-c — two adjacent groups' values joined (every subtree compressed, the bucket tree's own pairing).
#[must_use]
pub fn join_values(l: &SubValues, r: &SubValues) -> Option<SubValues> {
    Some(SubValues {
        gs: comp_native(&l.gs, &r.gs),
        ge: comp_native(&l.ge, &r.ge),
        ie: comp_native(&l.ie, &r.ie),
        we: comp_native(&l.we, &r.we),
        ce: comp_native(&l.ce, &r.ce),
        fw: l.fw + r.fw,
    })
}

// ───────────────────────────── U1e-b: the span-merge program ─────────────────────────────

/// ⭐ U1e-b — the span merge's KIND over its children (their span root kinds, in shard order) and the span's shape: a ROOT GROUP
/// (one group of every shard).
#[must_use]
pub fn span_merge_kind(span: u64, kids: &[SpanMergeKid<'_>]) -> Option<crate::tree_ssa::Kind> {
    group_kind(span, kids.len(), kids, true, GroupOut::Root)
}

/// ⭐ U1e-d — the span-merge tree's group size (the shards one leaf merge covers) and fan-in (a node's children): the parts tree's
/// merge fan-in, so a span-merge program verifies as many children as a block's merge does. Constants of the format.
pub const MERGE_GROUP: usize = crate::tree_ssa::FAN_IN;
pub const MERGE_FAN: usize = crate::tree_ssa::FAN_IN;

/// ⭐ U1e-d — ONE SPAN'S MERGED PROOF as a block carries it (`Class::SpanMerge`, postcard): the span, its width, the combined
/// values it ends at (G over every shard's span state, E the combined epoch chain) and the tree's root proof. A node checks it
/// against the G and E it holds and the span's headers ([`verify_span_merge_tree`]). SCALE: 76 bytes and one root proof.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SpanMergeProof {
    pub span: u64,
    pub k: u32,
    pub g_end: [u32; 8],
    pub e_end: [u32; 8],
    pub root: Vec<u8>,
    /// ⭐ U1e-g — at the first span of an epoch whose width MERGED down: G over the merged shards' epoch-start states and the
    /// reshard tree's root proving it from the G before ([`prove_reshard_tree`]); the span merge starts from that G. `None` at
    /// every other span (a split keeps G: `bucket_root`'s runs).
    pub reshard: Option<([u32; 8], Vec<u8>)>,
    /// ⭐⭐ SC9-EPOCH-FEES — the epoch's paying count over every shard the root states (`span_merge_io`'s `fees`; zero at a span that
    /// closes no epoch). The pools' credit at the epoch close: one protocol-wide number, never a block's or a shard's.
    #[serde(default)]
    pub fees_w: u64,
}

/// ⭐ U1e-d — PROVE ONE SPAN'S MERGED PROOF from the k shard span proofs a merger adopted and their start states: the ends natively
/// ([`verify_span_merged_native`], which also checks the states are `g_start`'s and every proof steps its own shard), each child
/// from its span root's node proof (its kind, claims and SSA proof), then the tree ([`prove_span_merge_tree`] at [`MERGE_GROUP`],
/// [`MERGE_FAN`]). `None` when any step does not hold. The work is the tree's (k / group group proofs and their nodes), all on the
/// caller's thread; nothing is kept. ⭐ U1e-g: `reshard` — at the first span after a MERGE reshard, the old widths' ends at the
/// epoch's start and the record: its tree is proven too and must end at `g_start` (the merged shards' states the span starts from).
#[must_use]
pub fn prove_span_merge_proof(span: u64, g_start: &Lanes, e_start: &Lanes, states: &[ShardSpanState], proofs: &[SpanProof], heads: &[RecordHead], reshard: Option<(&[Lanes], u64)>) -> Option<SpanMergeProof> {
    let k = proofs.len();
    let reshard = match reshard {
        Some((old, index)) => {
            let (g_new, root) = prove_reshard_tree(old, k, index)?;
            if g_new != *g_start {
                return None; // the merged shards' states are not the reshard's
            }
            Some((g_new.map(|x| p3_field::PrimeField32::as_canonical_u32(&x)), root))
        }
        None => None,
    };
    let shard_heads: Vec<ShardHeads> = (0..k).map(|j| shard_heads_of(heads, j)).collect::<Option<_>>()?;
    let (g_end, e_end, fees_w) = verify_span_merged_native(g_start, e_start, span, states, proofs, &shard_heads)?;
    let nodes: Vec<crate::tree_ssa::NodeProof> = proofs.iter().map(|sp| postcard::from_bytes(&sp.root).ok()).collect::<Option<_>>()?;
    let kids: Vec<SpanMergeKid<'_>> = (0..k)
        .map(|j| SpanMergeKid {
            kind: nodes[j].kind.clone(),
            claims: nodes[j].claims.clone(),
            proof: Some(&nodes[j].proof[..]),
            sp: Some(&proofs[j]),
            state: Some(&states[j]),
            heads: shard_heads[j].clone(),
            has_paths: !proofs[j].paths.is_empty(),
        })
        .collect();
    let root = prove_span_merge_tree(span, &kids, heads, e_start, MERGE_GROUP, MERGE_FAN)?;
    let u = |l: &Lanes| -> [u32; 8] { l.map(|x| p3_field::PrimeField32::as_canonical_u32(&x)) };
    Some(SpanMergeProof { span, k: k as u32, g_end: u(&g_end), e_end: u(&e_end), root, reshard, fees_w })
}

/// Domain of a span-merge subtree kind's digest ("SPRF").
const SPAN_REF_DOMAIN: u32 = 0x5350_5246;

/// The carried claims of every named subtree kind built in this process (`as_ref`), beside the program cache that holds its
/// program, in the same two generations (`tree_ssa::ProgramCache`): a lookup or a naming marks an entry fresh, and
/// [`trim_refs`] (called by `tree_ssa::trim_program_cache` when it drops programs) drops what was not. A verifier names every
/// subtree (`as_ref`) before it verifies, so a dropped name is registered again before it is read.
#[allow(clippy::type_complexity)]
fn ref_registry() -> &'static std::sync::Mutex<std::collections::HashMap<[u32; 8], (Vec<crate::tree_ssa::Kind>, bool)>> {
    static R: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<[u32; 8], (Vec<crate::tree_ssa::Kind>, bool)>>> = std::sync::OnceLock::new();
    R.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// ⭐ U1e-f — drop every subtree name not used since the last trim, then mark the rest not fresh (the program cache's rule).
pub fn trim_refs() {
    let mut r = ref_registry().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    r.retain(|_, e| e.1);
    for e in r.values_mut() {
        e.1 = false;
    }
}

/// ⭐ U1e-d — a named subtree's carried claims' kinds (empty for a name never built here: its program is not built either, so a
/// verify that names it fails closed at `tree_ssa::cached`).
#[must_use]
pub fn ref_carried(d: &[u32; 8]) -> Vec<crate::tree_ssa::Kind> {
    ref_registry().lock().unwrap_or_else(std::sync::PoisonError::into_inner).get_mut(d).map(|e| {
        e.1 = true;
        e.0.clone()
    }).unwrap_or_default()
}

/// ⭐ U1e-d — a full span-merge kind NAMED by its digest (Poseidon2 over its canonical encoding, three bytes a word), its carried
/// claims registered under the name: a parent's kind then names this subtree in 32 bytes, whatever it covers.
/// AI RESISTANT (a)/(d): two subtrees share a name only by a Poseidon2 collision; the name is derived by every verifier from the
/// headers, never read from a proof.
#[must_use]
pub fn as_ref(full: &crate::tree_ssa::Kind) -> crate::tree_ssa::Kind {
    let bytes = postcard::to_allocvec(full).unwrap_or_default();
    let mut words = vec![Fa4::from_u32(SPAN_REF_DOMAIN), w(bytes.len() as u64)];
    words.extend(bytes.chunks(3).map(|c| Fa4::from_u32(c.iter().fold(0u32, |a, &x| (a << 8) | u32::from(x)))));
    let d: [u32; 8] = sponge_words(&words).map(|x| p3_field::PrimeField32::as_canonical_u32(&x));
    let carried = crate::tree_ssa::carried(full);
    ref_registry().lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(d).or_insert_with(|| (carried, true)).1 = true;
    crate::tree_ssa::Kind::SpanRef(d)
}

/// ⭐ U1e-d — the claims a child of `kind` carries in a statement-only build: one a carried kind, its point the length of that kind's
/// program (`tree_ssa::merge_program`'s shells), zeros.
#[must_use]
pub fn shell_claims(kind: &crate::tree_ssa::Kind) -> Vec<crate::tree_ssa::ProgClaim> {
    crate::tree_ssa::carried(kind)
        .into_iter()
        .map(|kk| {
            let n = crate::tree_ssa::cached(&kk).map_or(0, |p| p.nvars);
            crate::tree_ssa::ProgClaim { kind: kk, y: vec![[0; 4]; n], v: vec![[0; 4]; crate::ssa::NFIXED] }
        })
        .collect()
}

/// ⭐ U1e-d — a shard's span ROOT KIND from its header-derived inputs alone (the leaves `span_fold_ssa::span_leaves` lays for the
/// merge forms: a record's block root where it carries one, its fold, the close; merged `FAN_IN` at a time), every program on the
/// way registered — so a verifier names each child of a span merge without its proof. `None` on a form a merge cannot state.
#[must_use]
pub fn span_root_kind(heads: &ShardHeads, has_paths: bool) -> Option<crate::tree_ssa::Kind> {
    use crate::span_fold_ssa::{part_kind, record_role, register_parts};
    if heads.counts.len() != SPAN_FIXED_RECORDS || heads.shapes.len() != SPAN_FIXED_RECORDS || heads.lockstep.len() != SPAN_FIXED_RECORDS || heads.ledger_binds.len() != SPAN_FIXED_RECORDS {
        return None;
    }
    let mut leaves = Vec::with_capacity(2 * SPAN_FIXED_RECORDS + 1);
    for r in 0..SPAN_FIXED_RECORDS {
        let n = heads.counts[r];
        let form = record_form(heads.shapes[r], &heads.lockstep[r], has_paths)?;
        let role = match form {
            RecordForm::Whole => 0,
            RecordForm::PartBelow => 1,
            RecordForm::LastPath => record_role(heads.shapes[r], true),
        };
        if !register_parts(n, role) {
            return None;
        }
        match form {
            RecordForm::Whole if n > 0 => leaves.push((crate::tree_ssa::block_root_kind(n, heads.ledger_binds[r])?, zero())),
            RecordForm::LastPath => leaves.push((crate::tree_ssa::block_root_kind(heads.lockstep[r].as_ref()?.1, heads.ledger_binds[r])?, zero())),
            _ => {}
        }
        leaves.push((part_kind(n, role), zero()));
    }
    leaves.push((crate::tree_ssa::Kind::SpanClose, zero()));
    crate::tree_ssa::merged_kind_io(&leaves).map(|x| x.0)
}

/// ⭐ U1e-d — shard `j`'s child of a span merge as a VERIFIER names it, from the span's headers alone: its heads
/// ([`shard_heads_of`]), its span root kind ([`span_root_kind`]) and its claims' shells. A span carries paths exactly when a record
/// is wide (SC8b: a sharded chain's wide blocks are lockstep under the parts root).
#[must_use]
pub fn kid_of_heads(heads: &[RecordHead], j: usize) -> Option<SpanMergeKid<'static>> {
    let sh = shard_heads_of(heads, j)?;
    let has_paths = heads.iter().any(|h| h.parts > 1);
    let kind = span_root_kind(&sh, has_paths)?;
    let claims = shell_claims(&kind);
    Some(SpanMergeKid { kind, claims, proof: None, sp: None, state: None, heads: sh, has_paths })
}

/// The role words a span-merge kind opens its shape code with (so a group and a node, a root and a sub, never share a program).
const ROLE_ROOT_GROUP: usize = 0;
const ROLE_SUB_GROUP: usize = 1;
const ROLE_SUB_NODE: usize = 2;
const ROLE_ROOT_NODE: usize = 3;

/// ⭐ U1e-c — a GROUP's kind: its shards' span root kinds and `[role, k_total, first]` then the span's shape code (`first`: the
/// group holds shard 0, whose records carry the objects). ⭐ U1e-d: a SUB group is named by its digest ([`as_ref`]), so the node
/// above names it in 32 bytes; a root group (every shard, k ≤ the group size) keeps its full kind (fixed by the group size).
#[must_use]
pub fn group_kind(span: u64, k_total: usize, kids: &[SpanMergeKid<'_>], first: bool, out: GroupOut) -> Option<crate::tree_ssa::Kind> {
    let heads: Vec<ShardHeads> = kids.iter().map(|k| k.heads.clone()).collect();
    let paths: Vec<bool> = kids.iter().map(|k| k.has_paths).collect();
    let role = if out == GroupOut::Root { ROLE_ROOT_GROUP } else { ROLE_SUB_GROUP };
    let mut code = vec![role, k_total, usize::from(first)];
    code.extend(shape_code(span, &heads, &paths)?);
    let full = crate::tree_ssa::Kind::SpanMerge(kids.iter().map(|k| k.kind.clone()).collect(), code);
    Some(if out == GroupOut::Sub { as_ref(&full) } else { full })
}

/// ⭐ U1e-c — a NODE's kind: its children's kinds (each a [`as_ref`] name, U1e-d) and `[role, k_total, child group size, closing
/// span]` (what fixes its rows); a sub node is itself named by its digest. Its size is a function of the fan-in, never of k.
#[must_use]
pub fn node_kind(span: u64, k_total: usize, child_kinds: &[crate::tree_ssa::Kind], g_child: usize, out: GroupOut) -> crate::tree_ssa::Kind {
    let es = EPOCH_FIXED_SPANS as u64;
    let role = if out == GroupOut::Root { ROLE_ROOT_NODE } else { ROLE_SUB_NODE };
    let full = crate::tree_ssa::Kind::SpanMerge(child_kinds.to_vec(), vec![role, k_total, g_child, usize::from(span % es == es - 1)]);
    if out == GroupOut::Sub { as_ref(&full) } else { full }
}

/// ⭐ U1e-c — a group's program (statement only), built once and cached by its kind.
pub fn group_program(span: u64, k_total: usize, kids: &[SpanMergeKid<'_>], first: bool, out: GroupOut) -> Result<std::sync::Arc<crate::ssa::Program>, String> {
    let kind = group_kind(span, k_total, kids, first, out).ok_or("a child's record form has no span-merge statement")?;
    if let Some(p) = crate::tree_ssa::cached(&kind) {
        return Ok(p);
    }
    let shells: Vec<SpanMergeKid<'_>> =
        kids.iter().map(|k| SpanMergeKid { kind: k.kind.clone(), claims: shell_claims(&k.kind), proof: None, sp: None, state: None, heads: k.heads.clone(), has_paths: k.has_paths }).collect();
    let (b, _) = span_group_builder(span, k_total, &shells, None, None, first, out, false)?;
    let (_, prog) = crate::ssa::lay(&b)?;
    Ok(crate::tree_ssa::remember(&kind, prog))
}

/// ⭐ U1e-c — a node's program (statement only), built once and cached by its kind; its children's claims are shells of their
/// kinds' (U1e-d), so a verifier with no child proof lays the same rows a prover does.
pub fn node_program(span: u64, k_total: usize, kids: &[SubKid<'_>], out: GroupOut) -> Result<std::sync::Arc<crate::ssa::Program>, String> {
    let kinds: Vec<crate::tree_ssa::Kind> = kids.iter().map(|k| k.kind.clone()).collect();
    let kind = node_kind(span, k_total, &kinds, kids.first().map_or(0, |k| k.g), out);
    if let Some(p) = crate::tree_ssa::cached(&kind) {
        return Ok(p);
    }
    let shells: Vec<SubKid<'_>> = kids.iter().map(|k| SubKid { kind: k.kind.clone(), claims: shell_claims(&k.kind), proof: None, vals: None, g: k.g }).collect();
    let (b, _) = span_node_builder(span, k_total, &shells, None, None, out, false)?;
    let (_, prog) = crate::ssa::lay(&b)?;
    Ok(crate::tree_ssa::remember(&kind, prog))
}

/// Prove a laid builder at a kind's parameters into a node proof (the statement's first eight lanes its io).
fn prove_built(b: &Builder, kind: crate::tree_ssa::Kind, claims: Vec<crate::tree_ssa::ProgClaim>, nvars: usize) -> Option<Vec<u8>> {
    if b.mismatch.is_some() {
        return None;
    }
    let (rows, laid) = crate::ssa::lay(b).ok()?;
    if laid.nvars != nvars {
        return None;
    }
    let cols = crate::ssa::execute(b, &rows, &laid).ok()?;
    let proof = crate::ssa_door::prove_at(&laid, cols, crate::tree_ssa::kind_params(&kind))?;
    let io: Lanes = core::array::from_fn(|l| b.val(laid.statement[l]));
    postcard::to_allocvec(&crate::tree_ssa::NodeProof { proof, nvars: laid.nvars, kind, io: io.map(|x| p3_field::PrimeField32::as_canonical_u32(&x)), claims, payments: 0 }).ok()
}

/// ⭐⭐ U1e-h — ONE PROVEN MEMBER of a span's span-merge tree: its kind, the values its statement names, its proof, and how many
/// consecutive shards it covers. What a prover hands up the tree (to the prover of its parent).
#[derive(Clone, Debug)]
pub struct TreeMember {
    pub kind: crate::tree_ssa::Kind,
    pub vals: SubValues,
    pub proof: Vec<u8>,
    pub g: usize,
}

/// ⭐⭐ U1e-h — PROVE ONE GROUP of `span`'s span-merge tree over `k` shards: `kids` the group's consecutive shards (`first` when it
/// starts at shard 0), each with its start state and adopted span proof — a job of its own (no state from any other group).
#[must_use]
pub fn prove_span_group(span: u64, k: usize, kids: &[SpanMergeKid<'_>], heads: &[RecordHead], first: bool) -> Option<TreeMember> {
    let es = EPOCH_FIXED_SPANS as u64;
    let closing = span % es == es - 1;
    let (mut starts, mut ends, mut closes) = (Vec::with_capacity(kids.len()), Vec::with_capacity(kids.len()), Vec::new());
    for kid in kids {
        let (s, sp) = (kid.state?, kid.sp?);
        let (n, c) = step_shard(s, span, sp, &kid.heads)?;
        starts.push(s.clone());
        ends.push(n);
        closes.extend(c);
    }
    if closing == closes.is_empty() {
        return None;
    }
    let fw = if closing { kids.iter().try_fold(0u64, |a, kid| a.checked_add(kid.sp?.w_close))? } else { 0 };
    let vals = group_values(k, &starts, &ends, &closes, fw)?;
    let kind = group_kind(span, k, kids, first, GroupOut::Sub)?;
    let prog = group_program(span, k, kids, first, GroupOut::Sub).ok()?;
    let (b, claims) = span_group_builder(span, k, kids, Some(heads), None, first, GroupOut::Sub, true).ok()?;
    let proof = prove_built(&b, kind.clone(), claims, prog.nvars)?;
    Some(TreeMember { kind, vals, proof, g: kids.len() })
}

/// ⭐⭐ U1e-h — PROVE ONE NODE of `span`'s span-merge tree over `k` shards from its children (adjacent members of equal size, in
/// shard order), stating its sub statement or, when it covers every shard, the ROOT (`e_start`: the combined epoch chain at the
/// span's start). A job of its own: its inputs are its children's members alone.
#[must_use]
pub fn prove_span_node(span: u64, k: usize, children: &[TreeMember], heads: &[RecordHead], e_start: &Lanes) -> Option<TreeMember> {
    let g = children.iter().map(|c| c.g).sum::<usize>();
    let out = if g == k { GroupOut::Root } else { GroupOut::Sub };
    let nodes: Vec<crate::tree_ssa::NodeProof> = children.iter().map(|x| postcard::from_bytes(&x.proof).ok()).collect::<Option<_>>()?;
    let subs: Vec<SubKid<'_>> = children.iter().zip(&nodes).map(|(x, n)| SubKid { kind: x.kind.clone(), claims: n.claims.clone(), proof: Some(&n.proof[..]), vals: Some(&x.vals), g: x.g }).collect();
    let kinds: Vec<crate::tree_ssa::Kind> = children.iter().map(|x| x.kind.clone()).collect();
    let kind = node_kind(span, k, &kinds, children.first()?.g, out);
    let prog = node_program(span, k, &subs, out).ok()?;
    let (b, claims) = span_node_builder(span, k, &subs, Some(heads), Some(e_start), out, true).ok()?;
    let proof = prove_built(&b, kind.clone(), claims, prog.nvars)?;
    let vals = children[1..].iter().try_fold(children[0].vals.clone(), |acc, x| join_values(&acc, &x.vals))?;
    Some(TreeMember { kind, vals, proof, g })
}

/// ⭐⭐ U1e-h (piece 3) — a [`TreeMember`] as it travels between subnets (route 7 of the forward ask): its kind, its five values as
/// canonical words, its proof and its size. One encoding: [`TreeMember::of_wire`] refuses a word at or past the field's order, so
/// no two wire forms name one member.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TreeMemberWire {
    pub kind: crate::tree_ssa::Kind,
    pub vals: [[u32; 8]; 5],
    /// ⭐⭐ SC9-EPOCH-FEES — the member's `SubValues::fw` (canonical; its statement binds it)
    #[serde(default)]
    pub fw: u32,
    pub proof: Vec<u8>,
    pub g: u32,
}

impl TreeMember {
    /// The wire form.
    #[must_use]
    pub fn to_wire(&self) -> TreeMemberWire {
        let u = |l: &Lanes| -> [u32; 8] { l.map(|x| p3_field::PrimeField32::as_canonical_u32(&x)) };
        let v = &self.vals;
        TreeMemberWire { kind: self.kind.clone(), vals: [u(&v.gs), u(&v.ge), u(&v.ie), u(&v.we), u(&v.ce)], fw: p3_field::PrimeField32::as_canonical_u32(&v.fw), proof: self.proof.clone(), g: self.g as u32 }
    }

    /// From the wire form; `None` on a non-canonical word or a size that is not a power of two.
    #[must_use]
    pub fn of_wire(w: TreeMemberWire) -> Option<Self> {
        let l = |a: &[u32; 8]| -> Option<Lanes> {
            let x: Lanes = a.map(Fa4::from_u32);
            (x.map(|f| p3_field::PrimeField32::as_canonical_u32(&f)) == *a).then_some(x)
        };
        let g = w.g as usize;
        if g == 0 || !g.is_power_of_two() {
            return None;
        }
        let fw = Fa4::from_u32(w.fw);
        if p3_field::PrimeField32::as_canonical_u32(&fw) != w.fw {
            return None;
        }
        let vals = SubValues { gs: l(&w.vals[0])?, ge: l(&w.vals[1])?, ie: l(&w.vals[2])?, we: l(&w.vals[3])?, ce: l(&w.vals[4])?, fw };
        Some(Self { kind: w.kind, vals, proof: w.proof, g })
    }
}

/// ⭐⭐ U1e-h (piece 3) — PROVE THE GROUP whose first shard is `a` from its shards' start states and adopted span proofs (in shard
/// order, `a` a multiple of their count): the kids built exactly as [`prove_span_merge_proof`] builds them, then
/// [`prove_span_group`]. The job of shard `a`'s subnet; `None` when a proof is not of its shard or span, or a step does not hold
/// (a wrong state or proof handed by a peer meets `step_shard`'s verify here, and the root's G at every node).
#[must_use]
pub fn prove_group_of(span: u64, k: usize, a: usize, states: &[ShardSpanState], proofs: &[SpanProof], heads: &[RecordHead]) -> Option<TreeMember> {
    let n = proofs.len();
    if n == 0 || states.len() != n || a % n != 0 || a + n > k {
        return None;
    }
    if proofs.iter().enumerate().any(|(i, sp)| sp.shard as usize != a + i || sp.span != span) {
        return None;
    }
    let shard_heads: Vec<ShardHeads> = (a..a + n).map(|j| shard_heads_of(heads, j)).collect::<Option<_>>()?;
    let nodes: Vec<crate::tree_ssa::NodeProof> = proofs.iter().map(|sp| postcard::from_bytes(&sp.root).ok()).collect::<Option<_>>()?;
    let kids: Vec<SpanMergeKid<'_>> = (0..n)
        .map(|i| SpanMergeKid {
            kind: nodes[i].kind.clone(),
            claims: nodes[i].claims.clone(),
            proof: Some(&nodes[i].proof[..]),
            sp: Some(&proofs[i]),
            state: Some(&states[i]),
            heads: shard_heads[i].clone(),
            has_paths: !proofs[i].paths.is_empty(),
        })
        .collect();
    prove_span_group(span, k, &kids, heads, a == 0)
}

/// ⭐⭐ U1e-h (piece 3) — THE MERGED PROOF a block carries, from the tree's ROOT member over all `k` shards: `G_end` is the root's
/// `ge`, `E_end` the combined close the root statement names (`epoch_step_of(E_start, ie, we, comp(tags_header(k), ce))` at an
/// epoch's last span, `E_start` otherwise), and at a merging reshard the reshard tree proven from the old ends (its G must be the
/// root's `gs`). What shard 0's subnet publishes; every node checks it by [`verify_span_merge_tree`] as any merged proof.
#[must_use]
pub fn span_merge_proof_of_root(span: u64, k: usize, root: &TreeMember, e_start: &Lanes, reshard: Option<(&[Lanes], u64)>) -> Option<SpanMergeProof> {
    if root.g != k || k <= MERGE_GROUP {
        return None;
    }
    let es = EPOCH_FIXED_SPANS as u64;
    let v = &root.vals;
    let e_end = if span % es == es - 1 {
        crate::epoch_chain::epoch_step_of(e_start, &v.ie, &v.we, &comp_native(&crate::span_chain::tags_header(k), &v.ce), span / es)
    } else {
        *e_start
    };
    let reshard = match reshard {
        Some((old, index)) => {
            let (g_new, rroot) = prove_reshard_tree(old, k, index)?;
            if g_new != v.gs {
                return None;
            }
            Some((g_new.map(|x| p3_field::PrimeField32::as_canonical_u32(&x)), rroot))
        }
        None => None,
    };
    let u = |l: &Lanes| -> [u32; 8] { l.map(|x| p3_field::PrimeField32::as_canonical_u32(&x)) };
    let fees_w = u64::from(p3_field::PrimeField32::as_canonical_u32(&v.fw));
    Some(SpanMergeProof { span, k: k as u32, g_end: u(&v.ge), e_end: u(&e_end), root: root.proof.clone(), reshard, fees_w })
}

/// ⭐⭐ U1e-c — PROVE THE SPAN-MERGE TREE over all k shards of `span`: groups of `group` consecutive shards (each its sub statement,
/// the c'' sponge chained group to group), then nodes of `fan` children level by level, the top one the ROOT (today's statement,
/// so [`verify_span_merge_tree`] and a flat [`prove_span_merge`] name the same thing). At `k ≤ group` it is one root group. Every
/// program has a fixed fan-in: constant whatever k is. The groups' and nodes' proofs are independent at each level (market jobs).
/// `None` when any step does not hold.
/// cons: none on state — nothing is written or kept: the span's proofs are built in RAM by the merger and only the root returned;
/// the merger's work is k/group group proofs plus (k/group − 1)/(fan − 1) node proofs a span, each of a fixed-size program
/// (f(group, fan), never f(k) per program), spread over the market's provers.
#[must_use]
pub fn prove_span_merge_tree(span: u64, kids: &[SpanMergeKid<'_>], heads: &[RecordHead], e_start: &Lanes, group: usize, fan: usize) -> Option<Vec<u8>> {
    let k = kids.len();
    if k <= group {
        return prove_span_merge(span, kids, heads, e_start);
    }
    if !group.is_power_of_two() || !fan.is_power_of_two() || fan < 2 || !k.is_power_of_two() {
        return None;
    }
    // ⭐⭐ U1e-h: the tree's members proven by the same two jobs any prover runs apart (`prove_span_group`, `prove_span_node`)
    let mut level: Vec<TreeMember> = kids.chunks(group).enumerate().map(|(gi, grp)| prove_span_group(span, k, grp, heads, gi == 0)).collect::<Option<_>>()?;
    while level.len() > 1 {
        level = level.chunks(fan).map(|c| prove_span_node(span, k, c, heads, e_start)).collect::<Option<_>>()?;
    }
    level.pop().map(|x| x.proof)
}

/// The kinds of one level of the span-merge tree by CLASS: its first, a middle and its last member (`count` members; a middle one
/// exists at ≥ 3, a distinct last at ≥ 2). Every middle member of a level has one kind: its shards are neither shard 0 (the
/// objects) nor the last (the lockstep last part), so its kind is its first middle's.
struct LevelKinds {
    count: usize,
    first: crate::tree_ssa::Kind,
    mid: Option<crate::tree_ssa::Kind>,
    last: Option<crate::tree_ssa::Kind>,
}

impl LevelKinds {
    fn at(&self, i: usize) -> Option<&crate::tree_ssa::Kind> {
        if i == 0 {
            Some(&self.first)
        } else if i + 1 == self.count {
            self.last.as_ref()
        } else {
            self.mid.as_ref()
        }
    }

    fn of(count: usize, f: &mut dyn FnMut(usize) -> Option<crate::tree_ssa::Kind>) -> Option<Self> {
        let first = f(0)?;
        let mid = if count >= 3 { Some(f(1)?) } else { None };
        let last = if count >= 2 { Some(f(count - 1)?) } else { None };
        Some(Self { count, first, mid, last })
    }
}

/// ⭐⭐ U1e-d — THE ROOT KIND of the span-merge tree over `k` shards, derived from the span's headers alone, every program on the
/// way built (statement only, cached by kind): each level's kinds by class ([`LevelKinds`]), so a verifier builds at most three
/// group programs and three node programs a level — O(log k) programs and kinds, never one a shard. `None` on a width or a form
/// the merge cannot state (a wide record's parts must be k).
#[must_use]
pub fn span_merge_root_kind(span: u64, k: usize, heads: &[RecordHead], group: usize, fan: usize) -> Option<crate::tree_ssa::Kind> {
    if k == 0 || !k.is_power_of_two() || heads.len() != SPAN_FIXED_RECORDS || heads.iter().any(|h| h.parts != 1 && h.parts as usize != k) {
        return None;
    }
    if k <= group {
        let kids: Vec<SpanMergeKid<'static>> = (0..k).map(|j| kid_of_heads(heads, j)).collect::<Option<_>>()?;
        span_merge_program(span, &kids).ok()?;
        return span_merge_kind(span, &kids);
    }
    if !group.is_power_of_two() || !fan.is_power_of_two() || fan < 2 {
        return None;
    }
    let mut level = LevelKinds::of(k / group, &mut |gi| {
        let kids: Vec<SpanMergeKid<'static>> = (gi * group..(gi + 1) * group).map(|j| kid_of_heads(heads, j)).collect::<Option<_>>()?;
        group_program(span, k, &kids, gi == 0, GroupOut::Sub).ok()?;
        group_kind(span, k, &kids, gi == 0, GroupOut::Sub)
    })?;
    let mut g = group;
    while level.count > 1 {
        let out = if level.count <= fan { GroupOut::Root } else { GroupOut::Sub };
        let below = &level;
        let next = LevelKinds::of(level.count.div_ceil(fan), &mut |i| {
            let kinds: Vec<crate::tree_ssa::Kind> = (i * fan..((i + 1) * fan).min(below.count)).map(|c| below.at(c).cloned()).collect::<Option<_>>()?;
            let shells: Vec<SubKid<'_>> = kinds.iter().map(|kk| SubKid { kind: kk.clone(), claims: shell_claims(kk), proof: None, vals: None, g }).collect();
            node_program(span, k, &shells, out).ok()?;
            Some(node_kind(span, k, &kinds, g, out))
        })?;
        g *= fan;
        level = next;
    }
    Some(level.first)
}

/// ⭐⭐ U1e-c/d — VERIFY the span-merge tree's ROOT, as a node does: the root kind derived from the headers
/// ([`span_merge_root_kind`]: O(log k) programs, built once each), and the ONE root proof checked against the statement recomputed
/// from what the node holds (G and E at the span's start and end, the headers' digest). No per-shard state, no per-shard proof.
/// §9.6: (1) PoW — each block's own; (2) the root by the SSA door, every claim it carries against a program this node built;
/// (3) value: none created — every shard's fold is its span root's, verified in circuit down the tree; (4) a second adoption is the
/// caller's `next_span` refusal; (5) one verification a span plus O(log k) cached program builds; (6) parity: at k ≤ group it is
/// [`verify_span_merge`], and every shard's step is [`step_shard`]'s, pinned; (7) constant in the bonded set and O(log k) in the
/// width; (8) AI RESISTANT (a): a lying merger meets the SSA door at every level, a relabelled child meets the bucket position.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn verify_span_merge_tree(g_start: &Lanes, e_start: &Lanes, g_end: &Lanes, e_end: &Lanes, fees: u64, span: u64, k: usize, heads: &[RecordHead], root: &[u8], group: usize, fan: usize) -> bool {
    let Some(kind) = span_merge_root_kind(span, k, heads, group, fan) else { return false };
    let Some(h) = headers_digest(heads) else { return false };
    let io = span_merge_io(g_start, g_end, e_start, e_end, &h, span, k, fees);
    crate::tree_ssa::verify_node_io(&kind, &span_merge_statement(&io, span), 0, root)
}

/// ⭐ U1e-b — the span-merge program of this shape, built once (statement only) and cached by its kind.
pub fn span_merge_program(span: u64, kids: &[SpanMergeKid<'_>]) -> Result<std::sync::Arc<crate::ssa::Program>, String> {
    let kind = span_merge_kind(span, kids).ok_or("a child's record form has no span-merge statement")?;
    if let Some(p) = crate::tree_ssa::cached(&kind) {
        return Ok(p);
    }
    let (b, _) = span_merge_builder(span, kids, None, None, false)?;
    let (_, prog) = crate::ssa::lay(&b)?;
    Ok(crate::tree_ssa::remember(&kind, prog))
}

/// ⭐ U1e-b — PROVE a span merge: the program of its shape, laid with its witness, proven at the merge rate; the node proof carries
/// the statement io (`span_merge_statement` of `span_merge_io`) and the claims the root folds. `None` when any step does not hold.
#[must_use]
pub fn prove_span_merge(span: u64, kids: &[SpanMergeKid<'_>], heads: &[RecordHead], e_start: &Lanes) -> Option<Vec<u8>> {
    let kind = span_merge_kind(span, kids)?;
    let prog = span_merge_program(span, kids).ok()?;
    let (b, claims) = span_merge_builder(span, kids, Some(heads), Some(e_start), true).ok()?;
    if b.mismatch.is_some() {
        return None;
    }
    let (rows, laid) = crate::ssa::lay(&b).ok()?;
    if laid.nvars != prog.nvars {
        return None;
    }
    let cols = crate::ssa::execute(&b, &rows, &laid).ok()?;
    let proof = crate::ssa_door::prove_at(&laid, cols, crate::tree_ssa::kind_params(&kind))?;
    let io: Lanes = core::array::from_fn(|l| b.val(laid.statement[l]));
    postcard::to_allocvec(&crate::tree_ssa::NodeProof { proof, nvars: laid.nvars, kind, io: io.map(|x| p3_field::PrimeField32::as_canonical_u32(&x)), claims, payments: 0 }).ok()
}

/// ⭐ U1e-b — shard `j`'s `verify_span` inputs at width `k`, from the span's record headers alone (the ONE spelling a node and a
/// merger use; U1e-d moves the node's follow path onto it): a padded part's count is its record's, a wide record is a lockstep part
/// `(j, k)` in SC8b path form (the header's part ios under the parts root, the block's whole count `payments × k`, its ledger-tree
/// io), the objects ride shard 0 only. `None` unless 16 heads.
#[must_use]
pub fn shard_heads_of(heads: &[RecordHead], j: usize) -> Option<ShardHeads> {
    if heads.len() != SPAN_FIXED_RECORDS {
        return None;
    }
    let wide = |h: &RecordHead| h.parts > 1;
    Some(ShardHeads {
        counts: heads.iter().map(|h| h.payments as usize).collect(),
        ledger_binds: heads.iter().map(|h| h.ledger_bind as usize).collect(),
        root_ios: heads.iter().map(|h| h.root_io).collect(),
        obj_ds: heads.iter().map(|h| if j == 0 { h.objects } else { zero() }).collect(),
        cert_ds: heads.iter().map(|h| h.cert_d).collect(),
        shapes: heads.iter().map(|h| if wide(h) { (j, h.parts as usize) } else { (0, 1) }).collect(),
        lockstep: heads
            .iter()
            .map(|h| wide(h).then(|| (Vec::new(), h.payments as usize * h.parts as usize, Some(h.ledger_tree))))
            .collect(),
    })
}

/// The SHAPE CODE of a span merge (`Kind::SpanMerge`'s second half): the span's position in its epoch, then per child per record
/// its form and whether it carries a block root. A node derives it from the headers; it fixes the program's rows.
#[must_use]
pub fn shape_code(span: u64, heads: &[ShardHeads], has_paths: &[bool]) -> Option<Vec<usize>> {
    let mut out = vec![(span % EPOCH_FIXED_SPANS as u64) as usize];
    for (h, &p) in heads.iter().zip(has_paths) {
        for r in 0..SPAN_FIXED_RECORDS {
            let form = record_form(h.shapes[r], &h.lockstep[r], p)?;
            let code = match form {
                RecordForm::Whole => 0,
                RecordForm::PartBelow => 1,
                RecordForm::LastPath => 2,
            };
            out.push(code * 4 + usize::from(h.counts[r] > 0) * 2 + h.shapes[r].0.min(1));
            out.push(h.shapes[r].1);
        }
    }
    Some(out)
}

/// The span-merge program's STATEMENT: `sponge(span_merge_io ‖ span_aux ‖ epoch_lanes ‖ epoch_aux ‖ end_aux × 16)` — the span's
/// constant words are statement words the node recomputes from the span number, so one program serves every span of a shape.
#[must_use]
pub fn span_merge_statement(io: &Lanes, span: u64) -> Lanes {
    let mut words: Vec<Fa4> = io.to_vec();
    words.extend(crate::span_chain::span_aux(span));
    words.extend(crate::span_fold_ssa::epoch_lanes(span));
    words.extend(crate::epoch_chain::epoch_aux(span / EPOCH_FIXED_SPANS as u64));
    for r in 0..SPAN_FIXED_RECORDS as u64 {
        words.extend(crate::absence_ssa::end_aux(span * SPAN_FIXED_RECORDS as u64 + r));
    }
    sponge_words(&words)
}

/// One child of a span merge: shard j's span root (its kind and claims from its node proof, its proof bytes), its span proof's
/// values and its start state (both `None` in a statement-only build), and its header-derived inputs.
pub struct SpanMergeKid<'a> {
    pub kind: crate::tree_ssa::Kind,
    pub claims: Vec<crate::tree_ssa::ProgClaim>,
    pub proof: Option<&'a [u8]>,
    pub sp: Option<&'a SpanProof>,
    pub state: Option<&'a ShardSpanState>,
    pub heads: ShardHeads,
    pub has_paths: bool,
}

fn assert_digest_eq(b: &mut Builder, x: &DigestAddrs, y: &DigestAddrs) {
    for l in 0..RATE {
        b.assert_eq(
            crate::ssa::Ext([x[l], crate::ssa::ZERO, crate::ssa::ZERO, crate::ssa::ZERO]),
            crate::ssa::Ext([y[l], crate::ssa::ZERO, crate::ssa::ZERO, crate::ssa::ZERO]),
        );
    }
}

fn assert_word_eq(b: &mut Builder, x: Addr, y: Addr) {
    b.assert_eq(
        crate::ssa::Ext([x, crate::ssa::ZERO, crate::ssa::ZERO, crate::ssa::ZERO]),
        crate::ssa::Ext([y, crate::ssa::ZERO, crate::ssa::ZERO, crate::ssa::ZERO]),
    );
}

/// ⭐⭐ U1e-b — THE SPAN-MERGE PROGRAM over k shard span roots of `span`: per child, its start state's digest at its bucket slot,
/// its first chain point equal to that state (the epoch tree reset at an opening span), its root io RECOMPUTED from its witness and
/// the span's header words and its root VERIFIED against it (`tree_ssa::emit_kid_at`, the parts tree's own child step), its
/// record-leaf roots checked as its chain's own record steps and its end as the span step, the frontier push, and at an epoch's last
/// span the shard's close; then `G_start`, `G_end` (bucket combinations), `E_end` (the combined close at a closing span), `H` (the
/// 16 record heads' words), and the statement ([`span_merge_statement`]) with the claims the root carries. `with_values`: a proving
/// build (the witness present). Mirrors [`verify_span_merged_native`] step for step.
#[allow(clippy::too_many_lines)]
pub fn span_merge_builder(span: u64, kids: &[SpanMergeKid<'_>], heads: Option<&[RecordHead]>, e_start: Option<&Lanes>, with_values: bool) -> Result<(Builder, Vec<crate::tree_ssa::ProgClaim>), String> {
    let k = kids.len();
    if k == 0 || !k.is_power_of_two() {
        return Err("a span merge is over a power of two of shards".into());
    }
    span_group_builder(span, k, kids, heads, e_start, true, GroupOut::Root, with_values)
}

/// What a span-merge program states: the ROOT statement ([`span_merge_statement`], a node checks it) or a GROUP's
/// ([`sub_statement`], its parent checks it in circuit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupOut {
    Root,
    Sub,
}

/// The span's shared words in circuit, loaded once a program: its constant words, the 16 record heads' words and their digest H,
/// and the span number (all bound through the statement the node recomputes).
pub struct SharedAddrs {
    pub span_aux: DigestAddrs,
    pub epoch_lanes: DigestAddrs,
    pub epoch_aux: DigestAddrs,
    pub end_aux: Vec<DigestAddrs>,
    pub root_ios: Vec<DigestAddrs>,
    pub objs: Vec<DigestAddrs>,
    pub ltrees: Vec<DigestAddrs>,
    /// FIN-FOLD-WINDOW-BIND: the heads' certified-list digests, absorbed into H
    pub certs: Vec<DigestAddrs>,
    pub h_d: DigestAddrs,
    pub span_w: Addr,
}

/// Load the span's shared words (zeros in a statement-only build), in one order for every span-merge program.
pub fn load_shared(b: &mut Builder, span: u64, heads: Option<&[RecordHead]>, with_values: bool) -> SharedAddrs {
    let zf = |v: Fa4| if with_values { v } else { Fa4::ZERO };
    let ld = |b: &mut Builder, l: &Lanes| arr8(&b.load(&l.map(zf)));
    let n_rec = SPAN_FIXED_RECORDS;
    let es = EPOCH_FIXED_SPANS as u64;
    let span_aux = ld(b, &crate::span_chain::span_aux(span));
    let epoch_lanes = ld(b, &crate::span_fold_ssa::epoch_lanes(span));
    let epoch_aux = ld(b, &crate::epoch_chain::epoch_aux(span / es));
    let end_aux: Vec<DigestAddrs> = (0..n_rec as u64).map(|r| ld(b, &crate::absence_ssa::end_aux(span * n_rec as u64 + r))).collect();
    let hz = RecordHead { root_io: zero(), ledger_bind: 0, payments: 0, objects: zero(), ledger_tree: zero(), parts: 0, cert_d: crate::span_fold_ssa::cert_none_digest() };
    let head = |r: usize| heads.and_then(|h| h.get(r)).unwrap_or(&hz);
    let mut h_words: Vec<Addr> = vec![b.konst(Fa4::from_u32(SPAN_HEADERS_DOMAIN))];
    let (mut root_ios, mut objs, mut ltrees) = (Vec::with_capacity(n_rec), Vec::with_capacity(n_rec), Vec::with_capacity(n_rec));
    let mut certs = Vec::with_capacity(n_rec);
    for r in 0..n_rec {
        let h = head(r).clone();
        let ri = ld(b, &h.root_io);
        let lb = b.load(&[zf(w(u64::from(h.ledger_bind)))])[0];
        let py = b.load(&[zf(w(u64::from(h.payments)))])[0];
        let ob = ld(b, &h.objects);
        let lt = ld(b, &h.ledger_tree);
        let pt = b.load(&[zf(w(u64::from(h.parts)))])[0];
        let cd = ld(b, &h.cert_d);
        h_words.extend_from_slice(&ri);
        h_words.extend_from_slice(&[lb, py]);
        h_words.extend_from_slice(&ob);
        h_words.extend_from_slice(&lt);
        h_words.push(pt);
        h_words.extend_from_slice(&cd);
        root_ios.push(ri);
        certs.push(cd);
        objs.push(ob);
        ltrees.push(lt);
    }
    let h_d = crate::tree_ssa::sponge_addrs(b, &h_words);
    // the span number is a LOADED word (bound through the statement the node recomputes), never a constant: one program a shape
    let span_w = b.load(&[zf(w(span))])[0];
    SharedAddrs { span_aux, epoch_lanes, epoch_aux, end_aux, root_ios, objs, ltrees, certs, h_d, span_w }
}

/// The statement words after an io (the span's constant words), sponged: [`span_merge_statement`] in circuit.
fn emit_statement(b: &mut Builder, io: &DigestAddrs, sh: &SharedAddrs) -> DigestAddrs {
    let mut st_words: Vec<Addr> = io.to_vec();
    st_words.extend_from_slice(&sh.span_aux);
    st_words.extend_from_slice(&sh.epoch_lanes);
    st_words.extend_from_slice(&sh.epoch_aux);
    for e in &sh.end_aux {
        st_words.extend_from_slice(e);
    }
    crate::tree_ssa::sponge_addrs(b, &st_words)
}

/// A group's values in circuit (the witness a parent loads, or the values a group computes).
#[derive(Clone, Debug)]
pub struct SubAddrs {
    pub gs: DigestAddrs,
    pub ge: DigestAddrs,
    pub ie: DigestAddrs,
    pub we: DigestAddrs,
    pub ce: DigestAddrs,
    pub fw: Addr,
}

/// [`sub_statement`] in circuit.
fn emit_sub_statement(b: &mut Builder, v: &SubAddrs, sh: &SharedAddrs, g: usize, k_total: usize) -> DigestAddrs {
    let mut words = vec![b.konst(Fa4::from_u32(SPAN_SUB_DOMAIN)), b.konst(w(k_total as u64)), b.konst(w(g as u64)), sh.span_w];
    for x in [&v.gs, &v.ge, &v.ie, &v.we, &v.ce] {
        words.extend_from_slice(x);
    }
    words.push(v.fw);
    words.extend_from_slice(&sh.h_d);
    let io = crate::tree_ssa::sponge_addrs(b, &words);
    emit_statement(b, &io, sh)
}

/// [`bucket_subtree`] in circuit.
pub fn emit_bucket_subtree(b: &mut Builder, vals: &[DigestAddrs], k_total: usize) -> Option<DigestAddrs> {
    let g = vals.len();
    if g == 0 || !g.is_power_of_two() || !k_total.is_power_of_two() || g > k_total || k_total > 1 << crate::span_chain::BUCKET_DEPTH {
        return None;
    }
    let runs = crate::span_chain::BUCKET_DEPTH - k_total.trailing_zeros() as usize;
    let mut level: Vec<DigestAddrs> = vals
        .iter()
        .map(|v| {
            let mut x = *v;
            for _ in 0..runs {
                x = emit_comp(b, x, x);
            }
            x
        })
        .collect();
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|p| emit_comp(b, p[0], p[1])).collect();
    }
    level.pop()
}

/// One child of a span-merge NODE: a group (or a node below) over `g` consecutive shards — its kind and claims from its node proof,
/// its proof bytes, and the values its statement names (`None` in a statement-only build).
pub struct SubKid<'a> {
    pub kind: crate::tree_ssa::Kind,
    pub claims: Vec<crate::tree_ssa::ProgClaim>,
    pub proof: Option<&'a [u8]>,
    pub vals: Option<&'a SubValues>,
    pub g: usize,
}

/// ⭐⭐ U1e-c — A NODE of the span-merge tree: its children's values loaded, each child's sub statement RECOMPUTED from them and the
/// span's shared words and the child VERIFIED against it (`tree_ssa::emit_kid_at`), the c'' sponge chained child to child (each
/// left out = the next in), the subtree roots joined level by level; it states its own sub statement (`out` Sub) or, as the ROOT
/// (`out` Root, its children cover every shard), the root statement — its sponge started from `combine_tags`' header and squeezed
/// into the combined close (`epoch_step_of` over the joined I_end and W) at a closing span. Mirrors [`join_values`] and
/// [`span_merge_io`] step for step. A node's program is a function of its fan-in and its children's kinds: constant whatever k is.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn span_node_builder(span: u64, k_total: usize, kids: &[SubKid<'_>], heads: Option<&[RecordHead]>, e_start: Option<&Lanes>, out: GroupOut, with_values: bool) -> Result<(Builder, Vec<crate::tree_ssa::ProgClaim>), String> {
    let f = kids.len();
    let g_child = kids.first().map_or(0, |c| c.g);
    let g = f * g_child;
    if f < 2 || !f.is_power_of_two() || kids.iter().any(|c| c.g != g_child) || !g.is_power_of_two() || g > k_total || (out == GroupOut::Root && g != k_total) {
        return Err("a span-merge node joins a power of two (≥ 2) of equal groups within the width (a root joins every shard)".into());
    }
    let gate = crate::ssa_inner::ssa_gate_program().ok_or("the universal gate does not trace")?;
    let mut b = Builder::new();
    let zf = |v: Fa4| if with_values { v } else { Fa4::ZERO };
    let ld = |b: &mut Builder, l: &Lanes| arr8(&b.load(&l.map(zf)));
    let es = EPOCH_FIXED_SPANS as u64;
    let closes_now = span % es == es - 1;
    let sh = load_shared(&mut b, span, heads, with_values);
    let mut groups: std::collections::BTreeMap<crate::tree_ssa::Kind, Vec<crate::fold_claims::Claim>> = std::collections::BTreeMap::new();
    let mut subs: Vec<SubAddrs> = Vec::with_capacity(f);
    for kid in kids {
        let v = kid.vals.filter(|_| with_values);
        let pick = |s: &SubValues| -> (Lanes, Lanes, Lanes, Lanes, Lanes) { (s.gs, s.ge, s.ie, s.we, s.ce) };
        let (gs0, ge0, ie0, we0, ce0) = v.map_or((zero(), zero(), zero(), zero(), zero()), pick);
        let fw0 = v.map_or(Fa4::ZERO, |s| s.fw);
        let fwa = b.load(&[fw0])[0];
        let sa = SubAddrs { gs: ld(&mut b, &gs0), ge: ld(&mut b, &ge0), ie: ld(&mut b, &ie0), we: ld(&mut b, &we0), ce: ld(&mut b, &ce0), fw: fwa };
        let stmt = emit_sub_statement(&mut b, &sa, &sh, kid.g, k_total);
        let prog = crate::tree_ssa::cached(&kid.kind).ok_or("a child group's program is not built")?;
        crate::tree_ssa::emit_kid_at(&mut b, &gate, &kid.kind, &prog, &stmt, &kid.claims, kid.proof.filter(|_| with_values), with_values, &mut groups)?;
        subs.push(sa);
    }
    // the subtree roots joined level by level (adjacent pairs: the bucket tree's own pairing; ⭐⭐ U1e-h c'' too, no chain)
    let join = |b: &mut Builder, xs: Vec<DigestAddrs>| -> DigestAddrs {
        let mut level = xs;
        while level.len() > 1 {
            level = level.chunks_exact(2).map(|p| emit_comp(b, p[0], p[1])).collect();
        }
        level[0]
    };
    let gs = join(&mut b, subs.iter().map(|s| s.gs).collect());
    let ge = join(&mut b, subs.iter().map(|s| s.ge).collect());
    let ie = join(&mut b, subs.iter().map(|s| s.ie).collect());
    let we = join(&mut b, subs.iter().map(|s| s.we).collect());
    let ce = join(&mut b, subs.iter().map(|s| s.ce).collect());
    // ⭐⭐ SC9b: the children's epoch paying counts summed
    let mut fw = b.konst(Fa4::ZERO);
    for s in &subs {
        fw = b.add(crate::absence_ssa::base(fw), crate::absence_ssa::base(s.fw)).0[0];
    }
    let stmt = match out {
        GroupOut::Sub => emit_sub_statement(&mut b, &SubAddrs { gs, ge, ie, we, ce, fw }, &sh, g, k_total),
        GroupOut::Root => {
            let e_s = ld(&mut b, e_start.unwrap_or(&zero()));
            let e_end = if closes_now {
                // ⭐⭐ U1e-h: the combined c'' is combine_tags' header over the joined subtree (`span_chain::combine_tags`)
                let hd = emit_tags_header(&mut b, k_total);
                let cc = emit_comp(&mut b, hd, ce);
                emit_epoch_step(&mut b, &e_s, &ie, &we, &cc, &sh.epoch_aux)
            } else {
                e_s
            };
            let dom = b.konst(Fa4::from_u32(SPAN_MERGE_DOMAIN));
            let kw = b.konst(w(k_total as u64));
            let mut io_words = vec![dom, kw, sh.span_w];
            for x in [gs, ge, e_s, e_end, sh.h_d] {
                io_words.extend_from_slice(&x);
            }
            io_words.push(fw);
            let io = crate::tree_ssa::sponge_addrs(&mut b, &io_words);
            emit_statement(&mut b, &io, &sh)
        }
    };
    let (claims_out, out_lanes) = crate::tree_ssa::fold_kid_groups(&mut b, &groups, with_values)?;
    let cd = crate::tree_ssa::sponge_addrs(&mut b, &out_lanes);
    let vals: Vec<Fa4> = stmt.iter().chain(&cd).map(|&a| if with_values { b.val(a) } else { Fa4::ZERO }).collect();
    let pv = b.public_vals(&vals);
    for l in 0..2 * RATE {
        let d = if l < RATE { stmt[l] } else { cd[l - RATE] };
        assert_word_eq(&mut b, d, pv[l]);
    }
    Ok((b, claims_out))
}

/// ⭐⭐ U1e-c — A GROUP of a span merge: `span_merge_builder`'s per-shard work over `kids` (consecutive shards of `k_total`), stating
/// the ROOT statement (`out` Root, the group is every shard) or its SUB statement (`out` Sub: its subtree values, c'' among them).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn span_group_builder(span: u64, k_total: usize, kids: &[SpanMergeKid<'_>], heads: Option<&[RecordHead]>, e_start: Option<&Lanes>, first: bool, out: GroupOut, with_values: bool) -> Result<(Builder, Vec<crate::tree_ssa::ProgClaim>), String> {
    if out == GroupOut::Root && !first {
        return Err("a root group holds every shard, shard 0 among them".into());
    }
    let k = kids.len();
    if k == 0 || !k.is_power_of_two() || !k_total.is_power_of_two() || k > k_total || (out == GroupOut::Root && k != k_total) {
        return Err("a span merge group is a power of two of shards within a power-of-two width (a root group is every shard)".into());
    }
    let gate = crate::ssa_inner::ssa_gate_program().ok_or("the universal gate does not trace")?;
    let mut b = Builder::new();
    let zf = |v: Fa4| if with_values { v } else { Fa4::ZERO };
    let ld = |b: &mut Builder, l: &Lanes| arr8(&b.load(&l.map(zf)));
    let n_rec = SPAN_FIXED_RECORDS;
    let es = EPOCH_FIXED_SPANS as u64;
    let (pos, opens, closes_now) = (span % es, span % es == 0, span % es == es - 1);
    let sh = load_shared(&mut b, span, heads, with_values);
    let (span_aux, epoch_lanes, epoch_aux) = (sh.span_aux, sh.epoch_lanes, sh.epoch_aux);
    let (end_aux, root_ios, objs, ltrees) = (sh.end_aux.clone(), sh.root_ios.clone(), sh.objs.clone(), sh.ltrees.clone());
    let certs = sh.certs.clone();
    let h_d = sh.h_d;
    let zero_d: DigestAddrs = [crate::ssa::ZERO; RATE];
    let empty = empty_imt();
    let empty_root = arr8(&b.load(&empty.0.map(zf)));
    let empty_n = b.load(&[zf(w(empty.1))])[0];
    let pos_w = b.konst(w(pos));
    let mut groups: std::collections::BTreeMap<crate::tree_ssa::Kind, Vec<crate::fold_claims::Claim>> = std::collections::BTreeMap::new();
    let (mut starts, mut ends, mut closes) = (Vec::with_capacity(k), Vec::with_capacity(k), Vec::with_capacity(k));
    let mut fw_kids: Vec<Addr> = Vec::with_capacity(k);
    for (j, kid) in kids.iter().enumerate() {
        // the start state, at its slot; its span position is the program's
        let st = load_state(&mut b, kid.state.filter(|_| with_values));
        assert_word_eq(&mut b, st.spans, pos_w);
        starts.push(emit_state_digest(&mut b, &st));
        // the child's witness and its first chain point = the state (the tree reset at an opening span)
        let ch = load_span_child(&mut b, kid.sp.filter(|_| with_values), &kid.heads);
        let (c0, i0, n0) = ch.chain[0];
        assert_digest_eq(&mut b, &c0, &st.c);
        if opens {
            assert_digest_eq(&mut b, &i0, &empty_root);
            assert_word_eq(&mut b, n0, empty_n);
        } else {
            assert_digest_eq(&mut b, &i0, &st.imt_root);
            assert_word_eq(&mut b, n0, st.imt_n);
        }
        // its root io recomputed, and its root verified against it
        let words = SpanWordsAddrs {
            root_ios: root_ios.clone(),
            // the objects ride shard 0 only: the group's first kid when the group holds shard 0 (U1e-d)
            obj_ds: if j == 0 && first { objs.clone() } else { vec![zero_d; n_rec] },
            cert_ds: certs.clone(),
            ledger_trees: ltrees.clone(),
            end_aux: end_aux.clone(),
            epoch_lanes,
            span_aux,
            closes_epoch: closes_now,
        };
        let io = emit_span_root_io(&mut b, &ch, &words, &kid.heads, kid.has_paths).ok_or("a child's record form has no span-merge statement")?;
        let prog = crate::tree_ssa::cached(&kid.kind).ok_or("a child span root's program is not built")?;
        crate::tree_ssa::emit_kid_at(&mut b, &gate, &kid.kind, &prog, &io, &kid.claims, kid.proof.filter(|_| with_values), with_values, &mut groups)?;
        // its record-leaf roots: the chain's own record steps, its end the span step over its sorted root
        let lanes = |u: &[u32; RATE]| -> Lanes { core::array::from_fn(|i| Fa4::from_u32(u[i])) };
        let ls: Vec<DigestAddrs> = (0..n_rec).map(|r| ld(&mut b, &kid.sp.and_then(|s| s.ls.get(r)).map_or(zero(), lanes))).collect();
        let s_root = ld(&mut b, &kid.sp.map_or(zero(), |s| lanes(&s.s_root)));
        for r in 0..n_rec {
            let step = emit_record_step(&mut b, &ch.chain[r].0, &ls[r], &ch.ts[r], &end_aux[r]);
            assert_digest_eq(&mut b, &step, &ch.chain[r + 1].0);
        }
        let c16 = ch.chain[n_rec].0;
        let span_end = emit_span_step(&mut b, &c16, &s_root, &span_aux);
        assert_digest_eq(&mut b, &span_end, &ch.c_end);
        // the frontier push and, at an epoch's last span, the shard's close (`close_single`) and the next epoch's start
        let sub = emit_span_subtree(&mut b, &ls).ok_or("a span's leaves are not 16")?;
        let (front, full) = emit_push_front(&mut b, &st.front, pos, sub);
        let (_, i_end, n_end) = ch.chain[n_rec];
        let end = if closes_now {
            let w_root = full.ok_or("an epoch's last span did not complete its frontier")?;
            // ⭐⭐ SC9b: the epoch tree's root is the one the child's epoch close states (its chain is in public form)
            let c_close = emit_combined_close(&mut b, &st.g_epoch, &[(ch.i_close, w_root, ch.c_end)], &epoch_aux).ok_or("one shard closes")?;
            closes.push((ch.i_close, w_root, ch.c_end));
            fw_kids.push(ch.w_close);
            StateAddrs { c: c_close, imt_root: empty_root, imt_n: empty_n, g_epoch: c_close, front: [zero_d; EPOCH_SPAN_LEVELS], spans: crate::ssa::ZERO }
        } else {
            let next = b.konst(w(pos + 1));
            StateAddrs { c: ch.c_end, imt_root: i_end, imt_n: n_end, g_epoch: st.g_epoch, front, spans: next }
        };
        ends.push(emit_state_digest(&mut b, &end));
    }
    // ⭐⭐ SC9-EPOCH-FEES: the group's shards' proven epoch paying counts summed (none at a span that closes no epoch)
    let mut fw = b.konst(Fa4::ZERO);
    for x in &fw_kids {
        fw = b.add(crate::absence_ssa::base(fw), crate::absence_ssa::base(*x)).0[0];
    }
    let stmt = match out {
        GroupOut::Root => {
            let g_start = emit_bucket_root(&mut b, &starts).ok_or("a power of two of shards")?;
            let g_end = emit_bucket_root(&mut b, &ends).ok_or("a power of two of shards")?;
            let e_s = ld(&mut b, e_start.unwrap_or(&zero()));
            let e_end = if closes_now { emit_combined_close(&mut b, &e_s, &closes, &epoch_aux).ok_or("the combined close")? } else { e_s };
            // the statement: span_merge_io, then the span's constant words, then the claims the root carries
            let dom = b.konst(Fa4::from_u32(SPAN_MERGE_DOMAIN));
            let kw = b.konst(w(k as u64));
            let mut io_words = vec![dom, kw, sh.span_w];
            for x in [g_start, g_end, e_s, e_end, h_d] {
                io_words.extend_from_slice(&x);
            }
            io_words.push(fw);
            let io = crate::tree_ssa::sponge_addrs(&mut b, &io_words);
            emit_statement(&mut b, &io, &sh)
        }
        GroupOut::Sub => {
            // ⭐ U1e-c: the group's subtree values; ⭐⭐ U1e-h its closes' c'' as one more subtree (no state from another group)
            let gs = emit_bucket_subtree(&mut b, &starts, k_total).ok_or("a power-of-two group")?;
            let ge = emit_bucket_subtree(&mut b, &ends, k_total).ok_or("a power-of-two group")?;
            let (ie, we, ce) = if closes_now {
                let ie = emit_bucket_subtree(&mut b, &closes.iter().map(|c| c.0).collect::<Vec<_>>(), k_total).ok_or("a power-of-two group")?;
                let we = emit_bucket_subtree(&mut b, &closes.iter().map(|c| c.1).collect::<Vec<_>>(), k_total).ok_or("a power-of-two group")?;
                let ce = emit_bucket_subtree(&mut b, &closes.iter().map(|c| c.2).collect::<Vec<_>>(), k_total).ok_or("a power-of-two group")?;
                (ie, we, ce)
            } else {
                (zero_d, zero_d, zero_d)
            };
            emit_sub_statement(&mut b, &SubAddrs { gs, ge, ie, we, ce, fw }, &sh, k, k_total)
        }
    };
    let (out, out_lanes) = crate::tree_ssa::fold_kid_groups(&mut b, &groups, with_values)?;
    let cd = crate::tree_ssa::sponge_addrs(&mut b, &out_lanes);
    let vals: Vec<Fa4> = stmt.iter().chain(&cd).map(|&a| if with_values { b.val(a) } else { Fa4::ZERO }).collect();
    let pv = b.public_vals(&vals);
    for l in 0..2 * RATE {
        let d = if l < RATE { stmt[l] } else { cd[l - RATE] };
        assert_word_eq(&mut b, d, pv[l]);
    }
    Ok((b, out))
}

// ───────────────────────────── U1e-g: a MERGE reshard's transition of G, proven by a tree of fixed fan-in ─────────────────────────────

/// Domain of a reshard's statement ("RSHD") and of a reshard subtree's ("RSSB").
pub const RESHARD_DOMAIN: u32 = 0x5253_4844;
pub const RESHARD_SUB_DOMAIN: u32 = 0x5253_5342;
/// The old shards one reshard leaf covers (fixed; a smaller width is one root leaf). Each costs one state digest, its bucket run
/// and its share of the merge tree: a leaf program of a constant size.
pub const RESHARD_GROUP: usize = 1 << 10;
const ROLE_RESHARD_GROUP: usize = 4;
const ROLE_RESHARD_NODE: usize = 5;

/// ⭐ SC4 / U1e-g — the T lanes of a MERGE step at `epoch` (a domain no record's tag digest can equal: a tags digest is a sponge of
/// tags, this a fixed lane pattern under a distinct first lane). THE ONE DEFINITION (`canon_chain::merge_t` reads it).
#[must_use]
pub fn merge_t(epoch: u64) -> Lanes {
    let mut t = zero();
    t[0] = Fa4::from_u64(0x5C4_3E26);
    t[1] = Fa4::from_u64(epoch & 0x3FFF_FFFF);
    t[2] = Fa4::from_u64(epoch >> 30);
    t
}

/// ⭐ U1e-g — ONE MERGE STEP: `a` absorbs `b` as a record step whose L is `b` and whose T is the merge domain at the step's index.
#[must_use]
pub fn merge_step(a: &Lanes, b: &Lanes, index: u64) -> Lanes {
    crate::span_chain::record_step_of(a, b, &merge_t(index / crate::span_chain::EPOCH_FIXED_RECORDS as u64), index)
}

/// ⭐ U1e-g — THE MERGE TREE of a merged shard's children (a power of two of them, in order): a balanced binary tree of
/// [`merge_step`]s, so a reshard of any ratio is proven by a tree of fixed fan-in (a sequential fold over r children is a chain of
/// r steps no fixed program holds). `None` unless a power of two.
#[must_use]
pub fn merge_tree(children: &[Lanes], index: u64) -> Option<Lanes> {
    if children.is_empty() || !children.len().is_power_of_two() {
        return None;
    }
    let mut level = children.to_vec();
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|p| merge_step(&p[0], &p[1], index)).collect();
    }
    level.pop()
}

/// ⭐ U1e-g — the merged ends of a MERGE reshard from `old` (k_old ends) to `k_new` shards at record `index`: shard j's end is the
/// merge tree of its children j·r … j·r + r − 1 (r = k_old / k_new). `None` unless both widths are powers of two and k_new < k_old.
#[must_use]
pub fn reshard_merge_ends(old: &[Lanes], k_new: usize, index: u64) -> Option<Vec<Lanes>> {
    let k_old = old.len();
    if !k_old.is_power_of_two() || !k_new.is_power_of_two() || k_new == 0 || k_new >= k_old {
        return None;
    }
    old.chunks_exact(k_old / k_new).map(|c| merge_tree(c, index)).collect()
}

/// The span-state digest of a shard at an epoch's start at chain end `c` (`ShardSpanState::at_epoch_start(c).digest()`).
#[must_use]
pub fn epoch_start_digest(c: &Lanes) -> Lanes {
    ShardSpanState::at_epoch_start(c).digest()
}

/// ⭐ U1e-g — a reshard's io: the widths, G over the old shards' epoch-start states and G over the new ones'.
#[must_use]
pub fn reshard_io(g_old: &Lanes, k_old: usize, g_new: &Lanes, k_new: usize) -> Lanes {
    let mut words = vec![Fa4::from_u32(RESHARD_DOMAIN), w(k_old as u64), w(k_new as u64)];
    words.extend_from_slice(g_old);
    words.extend_from_slice(g_new);
    sponge_words(&words)
}

/// ⭐ U1e-g — a reshard program's statement: its io, then the merge domain's lanes and the record's end aux at `index` (words the
/// verifier recomputes, so one program serves every reshard of one shape).
#[must_use]
pub fn reshard_statement(io: &Lanes, index: u64) -> Lanes {
    let mut words: Vec<Fa4> = io.to_vec();
    words.extend(merge_t(index / crate::span_chain::EPOCH_FIXED_RECORDS as u64));
    words.extend(crate::absence_ssa::end_aux(index));
    sponge_words(&words)
}

/// ⭐ U1e-g — a reshard subtree over `u` consecutive old shards: its old subtree root and, below one new shard (u < r), its merge
/// tree's value so far, or, at or above one (u ≥ r), its new subtree root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReshardValues {
    pub old: Lanes,
    pub x: Lanes,
}

/// ⭐ U1e-g — the reshard values of `u` consecutive old ends natively (the leaf's computation).
#[must_use]
pub fn reshard_group_values(ends: &[Lanes], k_old: usize, k_new: usize, index: u64) -> Option<ReshardValues> {
    let u = ends.len();
    let r = k_old / k_new.max(1);
    let old = bucket_subtree(&ends.iter().map(epoch_start_digest).collect::<Vec<_>>(), k_old)?;
    let x = if u < r {
        merge_tree(ends, index)?
    } else {
        let news: Vec<Lanes> = ends.chunks_exact(r).map(|c| merge_tree(c, index).map(|m| epoch_start_digest(&m))).collect::<Option<_>>()?;
        bucket_subtree(&news, k_new)?
    };
    Some(ReshardValues { old, x })
}

/// ⭐ U1e-g — two adjacent subtrees of `u` old shards each joined: the old roots by one compression; the merge values by one merge
/// step below a new shard, finalised to its new subtree (its epoch-start digest through its run) when they make one, and joined by
/// one compression above.
#[must_use]
pub fn reshard_join(l: &ReshardValues, r_: &ReshardValues, u: usize, k_old: usize, k_new: usize, index: u64) -> Option<ReshardValues> {
    let r = k_old / k_new.max(1);
    let old = comp_native(&l.old, &r_.old);
    let x = if 2 * u < r {
        merge_step(&l.x, &r_.x, index)
    } else if 2 * u == r {
        bucket_subtree(&[epoch_start_digest(&merge_step(&l.x, &r_.x, index))], k_new)?
    } else {
        comp_native(&l.x, &r_.x)
    };
    Some(ReshardValues { old, x })
}

/// ⭐ U1e-g — G before and after a merge reshard, natively: `(combine(old epoch-start states), combine(new ones))`.
#[must_use]
pub fn reshard_values(old: &[Lanes], k_new: usize, index: u64) -> Option<(Lanes, Lanes)> {
    let news = reshard_merge_ends(old, k_new, index)?;
    let g = |v: &[Lanes]| crate::span_chain::bucket_root(&v.iter().map(epoch_start_digest).collect::<Vec<_>>());
    Some((g(old)?, g(&news)?))
}

/// The reshard program's shared words in circuit: the merge domain's lanes and the end aux (loaded; the statement binds them).
struct ReshardWords {
    mt: DigestAddrs,
    ea: DigestAddrs,
    empty_root: DigestAddrs,
    empty_n: Addr,
    zero_w: Addr,
}

fn load_reshard_words(b: &mut Builder, index: u64, with_values: bool) -> ReshardWords {
    let zf = |v: Fa4| if with_values { v } else { Fa4::ZERO };
    let mt = arr8(&b.load(&merge_t(index / crate::span_chain::EPOCH_FIXED_RECORDS as u64).map(zf)));
    let ea = arr8(&b.load(&crate::absence_ssa::end_aux(index).map(zf)));
    let e = empty_imt();
    let empty_root = core::array::from_fn(|l| b.konst(e.0[l]));
    let empty_n = b.konst(w(e.1));
    let zero_w = b.konst(Fa4::ZERO);
    ReshardWords { mt, ea, empty_root, empty_n, zero_w }
}

/// [`epoch_start_digest`] in circuit.
fn emit_epoch_start_digest(b: &mut Builder, c: &DigestAddrs, rw: &ReshardWords) -> DigestAddrs {
    let dom = b.konst(Fa4::from_u32(SHARD_STATE_DOMAIN));
    let mut words = vec![dom, rw.empty_n, rw.zero_w];
    words.extend_from_slice(&rw.empty_root);
    words.extend_from_slice(c);
    words.extend(std::iter::repeat_n(rw.zero_w, RATE * EPOCH_SPAN_LEVELS));
    let sp = crate::tree_ssa::sponge_addrs(b, &words);
    emit_comp(b, *c, sp)
}

fn emit_merge_tree(b: &mut Builder, cs: &[DigestAddrs], rw: &ReshardWords) -> Option<DigestAddrs> {
    if cs.is_empty() || !cs.len().is_power_of_two() {
        return None;
    }
    let mut level = cs.to_vec();
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|p| emit_record_step(b, &p[0], &p[1], &rw.mt, &rw.ea)).collect();
    }
    level.pop()
}

fn emit_reshard_sub_statement(b: &mut Builder, old: &DigestAddrs, x: &DigestAddrs, u: usize, k_old: usize, k_new: usize, rw: &ReshardWords) -> DigestAddrs {
    let mut words = vec![b.konst(Fa4::from_u32(RESHARD_SUB_DOMAIN)), b.konst(w(k_old as u64)), b.konst(w(k_new as u64)), b.konst(w(u as u64))];
    words.extend_from_slice(old);
    words.extend_from_slice(x);
    let io = crate::tree_ssa::sponge_addrs(b, &words);
    emit_reshard_statement(b, &io, rw)
}

fn emit_reshard_statement(b: &mut Builder, io: &DigestAddrs, rw: &ReshardWords) -> DigestAddrs {
    let mut words = io.to_vec();
    words.extend_from_slice(&rw.mt);
    words.extend_from_slice(&rw.ea);
    crate::tree_ssa::sponge_addrs(b, &words)
}

fn emit_reshard_root(b: &mut Builder, old: &DigestAddrs, new: &DigestAddrs, k_old: usize, k_new: usize, rw: &ReshardWords) -> DigestAddrs {
    let mut words = vec![b.konst(Fa4::from_u32(RESHARD_DOMAIN)), b.konst(w(k_old as u64)), b.konst(w(k_new as u64))];
    words.extend_from_slice(old);
    words.extend_from_slice(new);
    let io = crate::tree_ssa::sponge_addrs(b, &words);
    emit_reshard_statement(b, &io, rw)
}

/// ⭐ U1e-g — A RESHARD LEAF over `u` consecutive old ends (`None` in a statement-only build): each old end's epoch-start digest
/// into the old subtree, the merge trees of its children into the new ends' digests and the new subtree (or, below one new shard,
/// the merge tree so far). States its sub statement, or as the ROOT (`u` = k_old) the reshard statement. No child: a leaf.
pub fn reshard_group_builder(u: usize, k_old: usize, k_new: usize, index: u64, ends: Option<&[Lanes]>, out: GroupOut) -> Result<Builder, String> {
    let r = k_old / k_new.max(1);
    if u == 0 || !u.is_power_of_two() || u > k_old || !k_new.is_power_of_two() || k_new >= k_old || (out == GroupOut::Root && u != k_old) || ends.is_some_and(|e| e.len() != u) {
        return Err("a reshard leaf covers a power of two of old shards of a merge (a root covers them all)".into());
    }
    let with_values = ends.is_some();
    let mut b = Builder::new();
    let rw = load_reshard_words(&mut b, index, with_values);
    let cs: Vec<DigestAddrs> = (0..u).map(|i| arr8(&b.load(&ends.map_or(zero(), |e| e[i])))).collect();
    let olds: Vec<DigestAddrs> = cs.iter().map(|c| emit_epoch_start_digest(&mut b, c, &rw)).collect();
    let old = emit_bucket_subtree(&mut b, &olds, k_old).ok_or("the old subtree")?;
    let x = if u < r {
        emit_merge_tree(&mut b, &cs, &rw).ok_or("the merge tree")?
    } else {
        let mut news = Vec::with_capacity(u / r);
        for ch in cs.chunks_exact(r) {
            let m = emit_merge_tree(&mut b, ch, &rw).ok_or("the merge tree")?;
            news.push(emit_epoch_start_digest(&mut b, &m, &rw));
        }
        emit_bucket_subtree(&mut b, &news, k_new).ok_or("the new subtree")?
    };
    let stmt = match out {
        GroupOut::Sub => emit_reshard_sub_statement(&mut b, &old, &x, u, k_old, k_new, &rw),
        GroupOut::Root => emit_reshard_root(&mut b, &old, &x, k_old, k_new, &rw),
    };
    let vals: Vec<Fa4> = stmt.iter().map(|&a| if with_values { b.val(a) } else { Fa4::ZERO }).collect();
    let pv = b.public_vals(&vals);
    for l in 0..RATE {
        assert_word_eq(&mut b, stmt[l], pv[l]);
    }
    Ok(b)
}

/// One child of a reshard node: its kind and claims (from its node proof), its proof bytes and values (`None` in a statement-only
/// build), and the old shards it covers.
pub struct ReshardKid<'a> {
    pub kind: crate::tree_ssa::Kind,
    pub claims: Vec<crate::tree_ssa::ProgClaim>,
    pub proof: Option<&'a [u8]>,
    pub vals: Option<&'a ReshardValues>,
    pub u: usize,
}

/// ⭐ U1e-g — A RESHARD NODE over two adjacent subtrees of `u` old shards each: each child's sub statement recomputed from its
/// loaded values and the child verified against it, then [`reshard_join`] in circuit. States its sub statement, or as the ROOT
/// (2u = k_old) the reshard statement.
pub fn reshard_node_builder(k_old: usize, k_new: usize, index: u64, kids: &[ReshardKid<'_>], out: GroupOut, with_values: bool) -> Result<(Builder, Vec<crate::tree_ssa::ProgClaim>), String> {
    let r = k_old / k_new.max(1);
    let [l, rr] = kids else { return Err("a reshard node joins two subtrees".into()) };
    let u = l.u;
    if rr.u != u || !u.is_power_of_two() || 2 * u > k_old || !k_new.is_power_of_two() || k_new >= k_old || (out == GroupOut::Root && 2 * u != k_old) {
        return Err("a reshard node joins two equal subtrees of a merge (a root joins them all)".into());
    }
    let gate = crate::ssa_inner::ssa_gate_program().ok_or("the universal gate does not trace")?;
    let mut b = Builder::new();
    let rw = load_reshard_words(&mut b, index, with_values);
    let mut groups: std::collections::BTreeMap<crate::tree_ssa::Kind, Vec<crate::fold_claims::Claim>> = std::collections::BTreeMap::new();
    let zf = |v: Fa4| if with_values { v } else { Fa4::ZERO };
    let mut got = Vec::with_capacity(2);
    for kid in kids {
        let v = kid.vals.filter(|_| with_values);
        let old = arr8(&b.load(&v.map_or(zero(), |v| v.old).map(zf)));
        let x = arr8(&b.load(&v.map_or(zero(), |v| v.x).map(zf)));
        let stmt = emit_reshard_sub_statement(&mut b, &old, &x, u, k_old, k_new, &rw);
        let prog = crate::tree_ssa::cached(&kid.kind).ok_or("a reshard child's program is not built")?;
        crate::tree_ssa::emit_kid_at(&mut b, &gate, &kid.kind, &prog, &stmt, &kid.claims, kid.proof.filter(|_| with_values), with_values, &mut groups)?;
        got.push((old, x));
    }
    let old = emit_comp(&mut b, got[0].0, got[1].0);
    let x = if 2 * u < r {
        emit_record_step(&mut b, &got[0].1, &got[1].1, &rw.mt, &rw.ea)
    } else if 2 * u == r {
        let m = emit_record_step(&mut b, &got[0].1, &got[1].1, &rw.mt, &rw.ea);
        let d = emit_epoch_start_digest(&mut b, &m, &rw);
        emit_bucket_subtree(&mut b, &[d], k_new).ok_or("the new subtree")?
    } else {
        emit_comp(&mut b, got[0].1, got[1].1)
    };
    let stmt = match out {
        GroupOut::Sub => emit_reshard_sub_statement(&mut b, &old, &x, 2 * u, k_old, k_new, &rw),
        GroupOut::Root => emit_reshard_root(&mut b, &old, &x, k_old, k_new, &rw),
    };
    let (claims_out, out_lanes) = crate::tree_ssa::fold_kid_groups(&mut b, &groups, with_values)?;
    let cd = crate::tree_ssa::sponge_addrs(&mut b, &out_lanes);
    let vals: Vec<Fa4> = stmt.iter().chain(&cd).map(|&a| if with_values { b.val(a) } else { Fa4::ZERO }).collect();
    let pv = b.public_vals(&vals);
    for l in 0..2 * RATE {
        let d = if l < RATE { stmt[l] } else { cd[l - RATE] };
        assert_word_eq(&mut b, d, pv[l]);
    }
    Ok((b, claims_out))
}

/// A reshard leaf's kind (a sub leaf named by its digest, [`as_ref`]).
#[must_use]
pub fn reshard_group_kind(u: usize, k_old: usize, k_new: usize, out: GroupOut) -> crate::tree_ssa::Kind {
    let full = crate::tree_ssa::Kind::SpanMerge(Vec::new(), vec![ROLE_RESHARD_GROUP, usize::from(out == GroupOut::Root), k_old, k_new, u]);
    if out == GroupOut::Sub { as_ref(&full) } else { full }
}

/// A reshard node's kind over its two children's kinds.
#[must_use]
pub fn reshard_node_kind(child: &crate::tree_ssa::Kind, u: usize, k_old: usize, k_new: usize, out: GroupOut) -> crate::tree_ssa::Kind {
    let full = crate::tree_ssa::Kind::SpanMerge(vec![child.clone(), child.clone()], vec![ROLE_RESHARD_NODE, usize::from(out == GroupOut::Root), k_old, k_new, u]);
    if out == GroupOut::Sub { as_ref(&full) } else { full }
}

fn reshard_group_program(u: usize, k_old: usize, k_new: usize, out: GroupOut) -> Result<(crate::tree_ssa::Kind, std::sync::Arc<crate::ssa::Program>), String> {
    let kind = reshard_group_kind(u, k_old, k_new, out);
    if let Some(p) = crate::tree_ssa::cached(&kind) {
        return Ok((kind, p));
    }
    let b = reshard_group_builder(u, k_old, k_new, 0, None, out)?;
    let (_, prog) = crate::ssa::lay(&b)?;
    Ok((kind.clone(), crate::tree_ssa::remember(&kind, prog)))
}

fn reshard_node_program(child: &crate::tree_ssa::Kind, u: usize, k_old: usize, k_new: usize, out: GroupOut) -> Result<(crate::tree_ssa::Kind, std::sync::Arc<crate::ssa::Program>), String> {
    let kind = reshard_node_kind(child, u, k_old, k_new, out);
    if let Some(p) = crate::tree_ssa::cached(&kind) {
        return Ok((kind, p));
    }
    let shells: Vec<ReshardKid<'_>> = (0..2).map(|_| ReshardKid { kind: child.clone(), claims: shell_claims(child), proof: None, vals: None, u }).collect();
    let (b, _) = reshard_node_builder(k_old, k_new, 0, &shells, out, false)?;
    let (_, prog) = crate::ssa::lay(&b)?;
    Ok((kind.clone(), crate::tree_ssa::remember(&kind, prog)))
}

/// ⭐⭐ U1e-g — THE ROOT KIND of a merge reshard's tree, derived from the widths alone (every leaf and every node of a level has one
/// kind: a reshard has no per-shard shape), its programs built once each: one a level, at most `BUCKET_DEPTH` levels (a constant of
/// the format). `None` on widths that are not a merge.
#[must_use]
pub fn reshard_root_kind(k_old: usize, k_new: usize) -> Option<crate::tree_ssa::Kind> {
    if !k_old.is_power_of_two() || !k_new.is_power_of_two() || k_new == 0 || k_new >= k_old {
        return None;
    }
    let u0 = k_old.min(RESHARD_GROUP);
    if u0 == k_old {
        return reshard_group_program(u0, k_old, k_new, GroupOut::Root).ok().map(|x| x.0);
    }
    let (mut kind, _) = reshard_group_program(u0, k_old, k_new, GroupOut::Sub).ok()?;
    let mut u = u0;
    while 2 * u < k_old {
        kind = reshard_node_program(&kind, u, k_old, k_new, GroupOut::Sub).ok()?.0;
        u *= 2;
    }
    reshard_node_program(&kind, u, k_old, k_new, GroupOut::Root).ok().map(|x| x.0)
}

/// ⭐⭐ U1e-g — PROVE a merge reshard of `old` (k_old ends at the epoch's start) to `k_new` shards at record `index`: leaves of
/// [`RESHARD_GROUP`] old shards, then nodes of two, level by level to the root. Returns `(G_new, root)`. `None` when a step does not
/// hold. The leaves and each level's nodes are independent (market jobs, U1e-h); nothing is kept.
#[must_use]
pub fn prove_reshard_tree(old: &[Lanes], k_new: usize, index: u64) -> Option<(Lanes, Vec<u8>)> {
    let k_old = old.len();
    let (_, g_new) = reshard_values(old, k_new, index)?;
    let u0 = k_old.min(RESHARD_GROUP);
    let leaf_out = if u0 == k_old { GroupOut::Root } else { GroupOut::Sub };
    let (kind0, prog0) = reshard_group_program(u0, k_old, k_new, leaf_out).ok()?;
    let mut level: Vec<(Vec<u8>, ReshardValues)> = Vec::with_capacity(k_old / u0);
    for ch in old.chunks_exact(u0) {
        let b = reshard_group_builder(u0, k_old, k_new, index, Some(ch), leaf_out).ok()?;
        let proof = prove_built(&b, kind0.clone(), Vec::new(), prog0.nvars)?;
        level.push((proof, reshard_group_values(ch, k_old, k_new, index)?));
    }
    let (mut kind, mut u) = (kind0, u0);
    while level.len() > 1 {
        let out = if level.len() == 2 { GroupOut::Root } else { GroupOut::Sub };
        let (nkind, nprog) = reshard_node_program(&kind, u, k_old, k_new, out).ok()?;
        let mut next = Vec::with_capacity(level.len() / 2);
        for p in level.chunks_exact(2) {
            let nodes: Vec<crate::tree_ssa::NodeProof> = p.iter().map(|x| postcard::from_bytes(&x.0).ok()).collect::<Option<_>>()?;
            let kids: Vec<ReshardKid<'_>> = p.iter().zip(&nodes).map(|(x, n)| ReshardKid { kind: kind.clone(), claims: n.claims.clone(), proof: Some(&n.proof[..]), vals: Some(&x.1), u }).collect();
            let (b, claims) = reshard_node_builder(k_old, k_new, index, &kids, out, true).ok()?;
            let proof = prove_built(&b, nkind.clone(), claims, nprog.nvars)?;
            next.push((proof, reshard_join(&p[0].1, &p[1].1, u, k_old, k_new, index)?));
        }
        level = next;
        kind = nkind;
        u *= 2;
    }
    level.pop().map(|x| (g_new, x.0))
}

/// ⭐⭐ U1e-g — VERIFY a merge reshard's root, as a node does: the root kind from the widths ([`reshard_root_kind`]), the statement
/// from the G it holds (`g_old`), the stated `g_new`, the widths and the record. §9.6: (1) PoW — the carrying block's; (2) the root by
/// the SSA door, every statement word derived here; (3) no value moves (G is a follower's state); (4) once a reshard (the caller's
/// next span); (5) one verification plus at most `BUCKET_DEPTH` cached programs; (6) parity with `Node::reshard`'s merge
/// (`reshard_merge_ends`, one definition); (7) constant in the bonded set and in the width (every width ≤ 2^BUCKET_DEPTH, a format
/// constant); (8) AI RESISTANT (a).
#[must_use]
pub fn verify_reshard_tree(g_old: &Lanes, k_old: usize, g_new: &Lanes, k_new: usize, index: u64, root: &[u8]) -> bool {
    let Some(kind) = reshard_root_kind(k_old, k_new) else { return false };
    let io = reshard_io(g_old, k_old, g_new, k_new);
    crate::tree_ssa::verify_node_io(&kind, &reshard_statement(&io, index), 0, root)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐⭐ U1e-d3b PIN — A CUSTODY TAKE IS CHECKED AGAINST G: for k = 2 … 1024, every shard's own span state takes at its slot of
    /// `combine`'s G along `state_siblings`; another shard's slot, a state with one field moved (its end, its epoch tree's count,
    /// its frontier) and a forged sibling are each refused.
    /// TWO-PARTY-REVIEWED: the merger (who holds every state, `state_siblings`) and the taker (`state_takes` over the state it built
    /// from a custodian's records) meet only at G, a chain value; the pin holds the two to the one bucket tree.
    #[test]
    fn u1e_d3b_a_custody_take_is_checked_against_g() {
        let lane = |x: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64(x * 13 + i as u64 + 1)) };
        for k in [2usize, 4, 16, 1024] {
            let states: Vec<ShardSpanState> = (0..k as u64)
                .map(|j| ShardSpanState { c: lane(100 + j), imt: (lane(200 + j), j), g_epoch: lane(300 + j), front: [lane(400 + j); EPOCH_SPAN_LEVELS], spans: j % 7 })
                .collect();
            let g = combine(&states).expect("a power of two");
            for j in [0usize, 1, k / 2, k - 1] {
                let sib = state_siblings(&states, j).expect("siblings");
                assert!(state_takes(&g, k, j, &states[j], &sib), "⛔ k = {k}: shard {j}'s own state did not take");
                assert!(!state_takes(&g, k, (j + 1) % k, &states[j], &sib), "⛔ k = {k}: shard {j}'s state took at another slot");
                let mut bad = states[j].clone();
                bad.c = lane(9_999);
                assert!(!state_takes(&g, k, j, &bad, &sib), "⛔ k = {k}: a moved end took");
                let mut bad = states[j].clone();
                bad.imt.1 += 1;
                assert!(!state_takes(&g, k, j, &bad, &sib), "⛔ k = {k}: a moved epoch-tree count took");
                let mut bad = states[j].clone();
                bad.front[0] = lane(8_888);
                assert!(!state_takes(&g, k, j, &bad, &sib), "⛔ k = {k}: a moved frontier took");
                let mut forged = sib.clone();
                forged[0] = lane(7_777);
                assert!(!state_takes(&g, k, j, &states[j], &forged), "⛔ k = {k}: a forged sibling took");
            }
        }
    }

    /// ⭐ U1e-g PIN — A MERGE RESHARD'S SUBTREES COMPOSE TO ITS WHOLE, AND A LIE MOVES G: for merges 8 → 4, 8 → 2, 8 → 1 and
    /// 16 → 4, leaves of 1, 2, 4 … old shards joined up by `reshard_join` reach exactly `reshard_values` (G before and after) and
    /// the merged ends are the merge trees of their children; a split keeps G (`bucket_root`'s runs); a relabelled child, another
    /// record or a dropped child changes the new G (refused at the root).
    /// TWO-PARTY-REVIEWED: pure functions of public values; the two sides are the reshard's provers (each states its subtree) and the
    /// follower that verifies the root, through these one spellings, against the flat natives the node's own reshard uses.
    #[test]
    fn u1e_g_reshard_subtrees_compose_and_a_lie_moves_g() {
        let lanes = |s: u32| -> Lanes { core::array::from_fn(|i| Fa4::from_u32(s * 31 + i as u32 + 1)) };
        let index = 3 * crate::span_chain::EPOCH_FIXED_RECORDS as u64;
        for (k_old, k_new) in [(8usize, 4usize), (8, 2), (8, 1), (16, 4)] {
            let old: Vec<Lanes> = (0..k_old as u32).map(lanes).collect();
            let (g_old, g_new) = reshard_values(&old, k_new, index).expect("a merge");
            let ends = reshard_merge_ends(&old, k_new, index).expect("merged ends");
            let r = k_old / k_new;
            for (j, e) in ends.iter().enumerate() {
                assert_eq!(Some(*e), merge_tree(&old[j * r..(j + 1) * r], index), "⛔ a merged end is not its children's merge tree");
            }
            for u0 in [1usize, 2, 4].into_iter().filter(|u| *u <= k_old / 2) {
                let mut level: Vec<ReshardValues> = old.chunks_exact(u0).map(|c| reshard_group_values(c, k_old, k_new, index).expect("a leaf")).collect();
                let mut u = u0;
                while level.len() > 1 {
                    level = level.chunks_exact(2).map(|p| reshard_join(&p[0], &p[1], u, k_old, k_new, index).expect("a join")).collect();
                    u *= 2;
                }
                assert_eq!(level[0], ReshardValues { old: g_old, x: g_new }, "⛔ the reshard's subtrees do not compose to G before and after ({k_old} → {k_new}, leaves of {u0})");
            }
            // lies: two children swapped, another record, a child dropped for its sibling
            let mut swapped = old.clone();
            swapped.swap(0, 1);
            assert_ne!(reshard_values(&swapped, k_new, index).map(|x| x.1), Some(g_new), "⛔ a relabelled child kept the new G");
            assert_ne!(reshard_values(&old, k_new, index + 1).map(|x| x.1), Some(g_new), "⛔ another record kept the new G");
            let mut dropped = old.clone();
            dropped[1] = dropped[0];
            assert_ne!(reshard_values(&dropped, k_new, index).map(|x| x.1), Some(g_new), "⛔ a dropped child kept the new G");
        }
        // a split keeps G: k values and 2k pairwise copies have one bucket root
        let vals: Vec<Lanes> = (0..4).map(|s| epoch_start_digest(&lanes(s))).collect();
        let doubled: Vec<Lanes> = vals.iter().flat_map(|v| [*v, *v]).collect();
        assert_eq!(crate::span_chain::bucket_root(&vals), crate::span_chain::bucket_root(&doubled), "⛔ a split moved G");
        assert!(reshard_values(&(0..4).map(lanes).collect::<Vec<_>>(), 4, index).is_none(), "⛔ a non-merge was taken as a merge");
    }

    /// ⭐ U1e-c PIN — SUBTREES COMPOSE TO THE WHOLE: a group's subtree root at the full width is `bucket_root`; two adjacent halves'
    /// subtree roots joined by one compression are the whole's, at 2, 4 and 8 shards; ⭐⭐ U1e-h the c'' joined from two groups'
    /// subtrees under the width's header is exactly `combine_tags`, each group computed with nothing from the other, and a moved c''
    /// in one group moves it.
    /// TWO-PARTY-REVIEWED: pure functions of public values; the two sides are the group mergers (each states its subtree) and the
    /// parent that joins them, through these one spellings, against the flat natives a node would compute.
    #[test]
    fn u1e_c_subtrees_compose_to_the_whole() {
        let lanes = |k: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64((k * 0x9E37 + i as u64 * 7919 + 11) % 2_130_706_433)) };
        for k in [2usize, 4, 8] {
            let vals: Vec<Lanes> = (0..k as u64).map(|j| lanes(70 + j)).collect();
            assert_eq!(bucket_subtree(&vals, k), crate::span_chain::bucket_root(&vals), "⛔ the full-width subtree is not bucket_root at {k}");
            let (l, r) = (bucket_subtree(&vals[..k / 2], k).expect("half"), bucket_subtree(&vals[k / 2..], k).expect("half"));
            assert_eq!(Some(comp_native(&l, &r)), crate::span_chain::bucket_root(&vals), "⛔ two halves do not join to the whole at {k}");
            let ts: Vec<Lanes> = (0..k as u64).map(|j| lanes(90 + j)).collect();
            // two groups, values joined
            let state = |j: u64| ShardSpanState::at_epoch_start(&lanes(200 + j));
            let s: Vec<ShardSpanState> = (0..k as u64).map(state).collect();
            let closes: Vec<(Lanes, Lanes, Lanes)> = (0..k).map(|j| (lanes(300 + j as u64), lanes(400 + j as u64), ts[j])).collect();
            let a = group_values(k, &s[..k / 2], &s[..k / 2], &closes[..k / 2], 0).expect("left");
            let b = group_values(k, &s[k / 2..], &s[k / 2..], &closes[k / 2..], 0).expect("right");
            let whole = join_values(&a, &b).expect("joined");
            assert_eq!(Some(whole.gs), combine(&s), "⛔ joined G is not the flat G at {k}");
            assert_eq!(Some(comp_native(&crate::span_chain::tags_header(k), &whole.ce)), crate::span_chain::combine_tags(&ts), "⛔ joined c'' is not combine_tags at {k}");
            let mut moved = closes.clone();
            moved[k - 1].2 = lanes(9_999);
            let b2 = group_values(k, &s[k / 2..], &s[k / 2..], &moved[k / 2..], 0).expect("right, moved");
            assert_ne!(join_values(&a, &b2).map(|x| x.ce), Some(whole.ce), "⛔ a moved c'' kept the joined subtree");
            // ⭐⭐ U1e-h piece 3: the root member's merged proof names the flat ends (G_end = G over the ends, E_end the combined close),
            // and a member's wire form is one encoding
            if k > MERGE_GROUP {
                let es = EPOCH_FIXED_SPANS as u64;
                let e0 = lanes(777);
                let root = TreeMember { kind: crate::tree_ssa::Kind::AbsenceWrap, vals: whole.clone(), proof: vec![7; 3], g: k };
                let mp = span_merge_proof_of_root(es - 1, k, &root, &e0, None).expect("a root member's merged proof");
                let flat = crate::epoch_chain::combined_close(&e0, &closes, 0).expect("the flat close");
                assert_eq!(mp.e_end, flat.map(|x| p3_field::PrimeField32::as_canonical_u32(&x)), "⛔ the root's E_end is not the flat combined close at {k}");
                assert_eq!(Some(mp.g_end.map(Fa4::from_u32)), combine(&s), "⛔ the root's G_end is not the flat G at {k}");
                assert_eq!(span_merge_proof_of_root(0, k, &root, &e0, None).map(|m| m.e_end), Some(e0.map(|x| p3_field::PrimeField32::as_canonical_u32(&x))), "⛔ a non-closing span moved E");
                assert!(span_merge_proof_of_root(es - 1, k * 2, &root, &e0, None).is_none(), "⛔ a member short of the width made a root");
                let w = root.to_wire();
                assert_eq!(TreeMember::of_wire(w.clone()).map(|m| m.vals), Some(whole.clone()), "⛔ a member's wire form does not round-trip");
                let mut bad = w;
                bad.vals[0][0] = 2_130_706_433; // the field's order: a second spelling of 0
                assert!(TreeMember::of_wire(bad).is_none(), "⛔ a non-canonical word was taken");
            }
        }
    }

    /// ⭐ U1e-b gadget PIN (5) — the chain's record and span steps, the combined tag digest and the (combined) epoch close in circuit
    /// equal their natives (`record_step_of`, `span_step_of`, `combine_tags` over 1 and 4, `combined_close` over 1 and 4 shards — the
    /// one-shard form IS `close_single`).
    /// TWO-PARTY-REVIEWED: the native spelling a node recomputes and the in-circuit spelling a merger proves; they must agree.
    #[test]
    fn u1e_b_the_step_and_close_gadgets_compute_their_natives() {
        let lanes = |k: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64((k * 0x9E37 + i as u64 * 7919 + 11) % 2_130_706_433)) };
        let val = |b: &Builder, d: &DigestAddrs| -> Lanes { core::array::from_fn(|i| b.val(d[i])) };
        let mut b = Builder::new();
        let ld = |b: &mut Builder, l: &Lanes| arr8(&b.load(l));
        let (c, l, t, s) = (lanes(1), lanes(2), lanes(3), lanes(4));
        let (index, span, epoch) = (5 * 16 + 2, 5u64, 0u64);
        let (ca, la, ta, sa) = (ld(&mut b, &c), ld(&mut b, &l), ld(&mut b, &t), ld(&mut b, &s));
        let ea = ld(&mut b, &crate::absence_ssa::end_aux(index));
        let spa = ld(&mut b, &crate::span_chain::span_aux(span));
        let rs = emit_record_step(&mut b, &ca, &la, &ta, &ea);
        assert_eq!(val(&b, &rs), crate::span_chain::record_step_of(&c, &l, &t, index), "⛔ record step");
        let ss = emit_span_step(&mut b, &ca, &sa, &spa);
        assert_eq!(val(&b, &ss), crate::span_chain::span_step_of(&c, &s, span), "⛔ span step");
        let ep = ld(&mut b, &crate::epoch_chain::epoch_aux(epoch));
        for k in [1usize, 4] {
            let closes: Vec<(Lanes, Lanes, Lanes)> = (0..k as u64).map(|j| (lanes(20 + j), lanes(30 + j), lanes(40 + j))).collect();
            let cl: Vec<(DigestAddrs, DigestAddrs, DigestAddrs)> = closes.iter().map(|(a, x, y)| (ld(&mut b, a), ld(&mut b, x), ld(&mut b, y))).collect();
            let tags: Vec<DigestAddrs> = cl.iter().map(|x| x.2).collect();
            let ct = emit_combine_tags(&mut b, &tags).expect("a power of two");
            assert_eq!(Some(val(&b, &ct)), crate::span_chain::combine_tags(&closes.iter().map(|x| x.2).collect::<Vec<_>>()), "⛔ combine_tags over {k}");
            let got = emit_combined_close(&mut b, &ca, &cl, &ep).expect("a power of two");
            assert_eq!(Some(val(&b, &got)), crate::epoch_chain::combined_close(&c, &closes, epoch), "⛔ combined close over {k}");
        }
        assert!(b.mismatch.is_none(), "⛔ a gadget left a mismatch: {:?}", b.mismatch);
    }

    /// ⭐ U1e-b PIN (4) — A CHILD SPAN ROOT'S IO, RECOMPUTED IN CIRCUIT, IS THE NATIVE ONE: for a whole-block shard (k = 1), a part
    /// below its block's last (k = 4, part 1, tied along its SC8b path) and a last part in path form (part 3), the in-circuit
    /// `emit_span_root_io` equals `span_tree_io(span_leaf_ios(..))` and leaves no mismatch. LIE: a header root io the part's path does
    /// not recombine to is refused natively (`None`) and leaves a mismatch on the builder (the proof would not hold).
    /// TWO-PARTY-REVIEWED: the native reference (a node's) and the in-circuit form (a merger's) must agree, and refuse alike.
    #[test]
    fn u1e_b_a_child_span_roots_io_recomputes_in_circuit() {
        let lanes = |k: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64((k * 0x9E37 + i as u64 * 7919 + 11) % 2_130_706_433)) };
        let u32s = |l: &Lanes| -> [u32; RATE] { core::array::from_fn(|i| p3_field::PrimeField32::as_canonical_u32(&l[i])) };
        let val = |b: &Builder, d: &DigestAddrs| -> Lanes { core::array::from_fn(|i| b.val(d[i])) };
        let span = 7u64;
        let n_rec = SPAN_FIXED_RECORDS;
        let k = 4usize;
        let part_ios: Vec<Lanes> = (0..k as u64).map(|j| lanes(700 + j)).collect();
        let upper: Vec<Lanes> = (0..k as u64).map(|j| lanes(800 + j)).collect();
        let lio = lanes(900);
        let root = crate::span_fold_ssa::recombine_io(&part_ios, &lio, &upper);
        let case = |j: usize, kk: usize, bad_root: bool| -> (SpanProof, ShardHeads) {
            let paths: Vec<crate::span_fold_ssa::SpanPath> = if kk > 1 {
                let (steps, top) = crate::span_fold_ssa::part_path(&part_ios, &upper, j).expect("a path");
                let sibs: Vec<[u32; RATE]> = steps.iter().filter_map(|s| s.sibling.map(|x| u32s(&x))).collect();
                let pays: Vec<[u32; RATE]> = steps.iter().filter(|s| s.sibling.is_some()).map(|s| u32s(&s.payout)).collect();
                vec![crate::span_fold_ssa::SpanPath { sibs, pays, top: u32s(&top) }; n_rec]
            } else {
                Vec::new()
            };
            let below = kk > 1 && j + 1 < kk;
            let sp = SpanProof {
                span,
                chain: (0..=n_rec as u64).map(|i| (u32s(&lanes(i)), (u32s(&lanes(50 + i)), i))).collect(),
                ts: (0..n_rec as u64).map(|r| u32s(&lanes(100 + r))).collect(),
                c_end: u32s(&lanes(999)),
                root: Vec::new(),
                parts: (0..n_rec).map(|_| if below { u32s(&part_ios[j]) } else { [0; RATE] }).collect(),
                shard: j as u32,
                ls: Vec::new(),
                s_root: [0; RATE],
                paths,
                i_close: [0; RATE],
                w_close: 0,
                cert_proofs: Vec::new(),
            };
            let rio = if bad_root { lanes(1234) } else if kk > 1 { root } else { lanes(321) };
            let heads = ShardHeads {
                counts: vec![32; n_rec],
                ledger_binds: vec![3; n_rec],
                root_ios: vec![rio; n_rec],
                obj_ds: vec![zero(); n_rec],
                cert_ds: vec![crate::span_fold_ssa::cert_none_digest(); n_rec],
                shapes: vec![(j, kk); n_rec],
                lockstep: (0..n_rec).map(|_| if kk > 1 { Some((Vec::new(), 32 * kk, Some(lio))) } else { None }).collect(),
            };
            (sp, heads)
        };
        for (j, kk, bad) in [(0usize, 1usize, false), (1, k, false), (3, k, false), (1, k, true)] {
            let (sp, heads) = case(j, kk, bad);
            let native = span_leaf_ios(&sp, &heads).and_then(|l| span_tree_io(&l));
            let mut b = Builder::new();
            let kid = load_span_child(&mut b, Some(&sp), &heads);
            let words = SpanWordsAddrs {
                root_ios: heads.root_ios.iter().map(|x| arr8(&b.load(x))).collect(),
                obj_ds: heads.obj_ds.iter().map(|x| arr8(&b.load(x))).collect(),
                cert_ds: heads.cert_ds.iter().map(|x| arr8(&b.load(x))).collect(),
                ledger_trees: (0..n_rec).map(|_| arr8(&b.load(&lio))).collect(),
                end_aux: (0..n_rec as u64).map(|r| arr8(&b.load(&crate::absence_ssa::end_aux(span * n_rec as u64 + r)))).collect(),
                epoch_lanes: arr8(&b.load(&crate::span_fold_ssa::epoch_lanes(span))),
                span_aux: arr8(&b.load(&crate::span_chain::span_aux(span))),
                closes_epoch: crate::span_fold_ssa::closes_epoch(span),
            };
            let got = emit_span_root_io(&mut b, &kid, &words, &heads, !sp.paths.is_empty()).expect("a merge form");
            if bad {
                assert!(native.is_none(), "⛔ LIE: a root io the part's path does not reach was taken natively");
                assert!(b.mismatch.is_some(), "⛔ LIE: a root io the part's path does not reach left no mismatch in circuit");
            } else {
                assert!(b.mismatch.is_none(), "⛔ an honest child (part {j} of {kk}) left a mismatch: {:?}", b.mismatch);
                assert_eq!(Some(val(&b, &got)), native, "⛔ the in-circuit root io of part {j} of {kk} is not the native's");
            }
        }
    }

    /// ⭐ U1e-b gadget PIN (3) — a part's SC8b recombination in circuit equals `recombine_along` (and so `recombine_io` over every
    /// part) for every part of 5 and 8 parts (odd tails included).
    /// TWO-PARTY-REVIEWED: the native spelling a node recomputes and the in-circuit spelling a merger proves; they must agree.
    #[test]
    fn u1e_b_the_recombination_gadget_computes_its_native() {
        let lanes = |k: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64((k * 0x9E37 + i as u64 * 7919 + 11) % 2_130_706_433)) };
        let val = |b: &Builder, d: &DigestAddrs| -> Lanes { core::array::from_fn(|i| b.val(d[i])) };
        let mut b = Builder::new();
        for k in [5usize, 8] {
            let parts: Vec<Lanes> = (0..k as u64).map(|j| lanes(300 + j)).collect();
            let upper: Vec<Lanes> = (0..k as u64).map(|j| lanes(400 + j)).collect();
            let lio = lanes(500);
            let whole = crate::span_fold_ssa::recombine_io(&parts, &lio, &upper);
            for j in 0..k {
                let (steps, top) = crate::span_fold_ssa::part_path(&parts, &upper, j).expect("a path");
                assert_eq!(crate::span_fold_ssa::recombine_along(&parts[j], &steps, &lio, &top), whole, "CALIBRATION: the native path recombines");
                let sa: Vec<PathStepAddrs> = steps
                    .iter()
                    .map(|s| PathStepAddrs { sibling: s.sibling.map(|x| arr8(&b.load(&x))), right: s.right, payout: arr8(&b.load(&s.payout)) })
                    .collect();
                let (pa, la, ta) = (arr8(&b.load(&parts[j])), arr8(&b.load(&lio)), arr8(&b.load(&top)));
                let got = emit_recombine_along(&mut b, &pa, &sa, &la, &ta);
                assert_eq!(val(&b, &got), whole, "⛔ part {j} of {k} recombined in circuit to another root io");
            }
        }
        assert!(b.mismatch.is_none(), "⛔ a gadget left a mismatch: {:?}", b.mismatch);
    }

    /// ⭐ U1e-b gadget PIN (2) — a record's leaf io, the span close io and a span tree merge's io in circuit equal their natives
    /// (`block_fold_io` with and without siblings, `span_close_io`, `merge_io` over the zero payout).
    /// TWO-PARTY-REVIEWED: the native spelling a node recomputes and the in-circuit spelling a merger proves; they must agree.
    #[test]
    fn u1e_b_the_leaf_io_gadgets_compute_their_natives() {
        let lanes = |k: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64((k * 0x9E37 + i as u64 * 7919 + 11) % 2_130_706_433)) };
        let val = |b: &Builder, d: &DigestAddrs| -> Lanes { core::array::from_fn(|i| b.val(d[i])) };
        let mut b = Builder::new();
        let mut ld = |b: &mut Builder, l: &Lanes| arr8(&b.load(l));
        let (c0, c1, i0, i1, slot, od, t) = (lanes(1), lanes(2), lanes(3), lanes(4), lanes(5), lanes(6), lanes(7));
        let cd = lanes(8);
        let (span, index) = (9u64, 9 * 16 + 3);
        let ea = crate::absence_ssa::end_aux(index);
        let el = crate::span_fold_ssa::epoch_lanes(span);
        let sibs_n = [lanes(40), lanes(41), lanes(42)];
        for with_sibs in [false, true] {
            let sib_n: &[Lanes] = if with_sibs { &sibs_n } else { &[] };
            let sib_a: Vec<DigestAddrs> = sib_n.iter().map(|s| ld(&mut b, s)).collect();
            let r = RecordIoAddrs {
                c0: ld(&mut b, &c0),
                i0: ld(&mut b, &i0),
                n0: b.load(&[Fa4::from_u64(17)])[0],
                c1: ld(&mut b, &c1),
                i1: ld(&mut b, &i1),
                n1: b.load(&[Fa4::from_u64(25)])[0],
                slot: ld(&mut b, &slot),
                obj_d: ld(&mut b, &od),
                cert_d: ld(&mut b, &cd),
                t: ld(&mut b, &t),
                end_aux: ld(&mut b, &ea),
                epoch_lanes: ld(&mut b, &el),
                siblings: &sib_a,
            };
            let io = emit_block_fold_io(&mut b, &r);
            let native = crate::span_fold_ssa::block_fold_io(&c0, &c1, &(i0, 17), &(i1, 25), &slot, &od, &cd, &t, index, span, sib_n);
            assert_eq!(val(&b, &io), native, "⛔ the in-circuit leaf io (siblings: {with_sibs}) is not block_fold_io");
        }
        let ts: Vec<Lanes> = (0..16).map(|r| lanes(60 + r)).collect();
        let ta: Vec<DigestAddrs> = ts.iter().map(|x| ld(&mut b, x)).collect();
        let sa = ld(&mut b, &crate::span_chain::span_aux(span));
        let (c16a, cea) = (ld(&mut b, &c0), ld(&mut b, &c1));
        let close = emit_span_close_io(&mut b, &c16a, &cea, &ta, &sa);
        assert_eq!(val(&b, &close), crate::span_fold_ssa::span_close_io(&c0, &c1, &ts, span), "⛔ the in-circuit close io is not span_close_io");
        let kids: Vec<Lanes> = (0..5).map(|r| lanes(80 + r)).collect();
        let ka: Vec<DigestAddrs> = kids.iter().map(|x| ld(&mut b, x)).collect();
        let m = emit_merge_io(&mut b, &ka);
        assert_eq!(val(&b, &m), crate::tree_ssa::merge_io(&kids, &zero()), "⛔ the in-circuit merge io is not merge_io");
        assert!(b.mismatch.is_none(), "⛔ a gadget left a mismatch: {:?}", b.mismatch);
    }

    /// ⭐ U1e-b gadget PIN — each in-circuit gadget computes its native twin's value exactly, on the builder, with no mismatch: the
    /// state digest, the bucket combination over 4 and 8 shards, the span subtree and the frontier over a whole epoch (its window
    /// root at the 32nd span). A gadget that drifted from its native would make the merge prove a G no node recomputes.
    /// TWO-PARTY-REVIEWED: the native spelling (what a node recomputes) and the in-circuit spelling (what a merger proves) are the two
    /// sides; the assertion is that they agree value for value.
    #[test]
    fn u1e_b_the_span_merge_gadgets_compute_their_natives() {
        let lanes = |k: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64((k * 0x9E37 + i as u64 * 7919 + 11) % 2_130_706_433)) };
        let val = |b: &Builder, d: &DigestAddrs| -> Lanes { core::array::from_fn(|i| b.val(d[i])) };
        let mut b = Builder::new();
        let states: Vec<ShardSpanState> = (0..8u64)
            .map(|j| ShardSpanState { c: lanes(j), imt: (lanes(10 + j), j), g_epoch: lanes(20 + j), front: [lanes(30 + j); EPOCH_SPAN_LEVELS], spans: j })
            .collect();
        let sa: Vec<StateAddrs> = states.iter().map(|s| load_state(&mut b, Some(s))).collect();
        let ds: Vec<DigestAddrs> = sa.iter().map(|s| emit_state_digest(&mut b, s)).collect();
        for (d, s) in ds.iter().zip(&states) {
            assert_eq!(val(&b, d), s.digest(), "⛔ the in-circuit state digest is not the native's");
        }
        for k in [4usize, 8] {
            let r = emit_bucket_root(&mut b, &ds[..k]).expect("a power of two");
            assert_eq!(Some(val(&b, &r)), combine(&states[..k]), "⛔ the in-circuit combination over {k} shards is not G");
        }
        assert!(emit_bucket_root(&mut b, &ds[..3]).is_none(), "⛔ three shards combined in circuit");
        let ls: Vec<Lanes> = (0..crate::span_chain::EPOCH_FIXED_RECORDS as u64).map(|r| lanes(1000 + r)).collect();
        let la: Vec<DigestAddrs> = ls.iter().map(|l| arr8(&b.load(l))).collect();
        let mut front = [[crate::ssa::ZERO; RATE]; EPOCH_SPAN_LEVELS];
        let mut root = None;
        for (s, chunk) in la.chunks(SPAN_FIXED_RECORDS).enumerate() {
            let sub = emit_span_subtree(&mut b, chunk).expect("16");
            assert_eq!(Some(val(&b, &sub)), span_subtree(&ls[s * 16..s * 16 + 16]), "⛔ the in-circuit span subtree is not the native's");
            let (f, r) = emit_push_front(&mut b, &front, s as u64, sub);
            front = f;
            root = root.or(r);
        }
        assert_eq!(root.map(|r| val(&b, &r)), crate::span_chain::window_root(&ls), "⛔ the in-circuit frontier's root is not the window tree's");
        assert!(b.mismatch.is_none(), "⛔ a gadget left a mismatch on the builder: {:?}", b.mismatch);
    }

    fn lanes(k: u64) -> Lanes {
        core::array::from_fn(|i| Fa4::from_u64((k * 0x9E37 + i as u64 * 7919 + 11) % 2_130_706_433))
    }

    fn head(r: u64) -> RecordHead {
        RecordHead { root_io: lanes(100 + r), ledger_bind: 3, payments: 32, objects: zero(), ledger_tree: lanes(200 + r), parts: 4, cert_d: crate::span_fold_ssa::cert_none_digest() }
    }

    /// ⭐ U1e-a PIN — the combined values are position- and content-binding, and the frontier IS the window tree: a state moved to
    /// another shard's slot, a changed state (end, tree count, epoch start, a frontier slot), a changed header field, another span or
    /// width each change the statement; a count that is not a power of two or a header list of the wrong length combines nothing; 32
    /// span subtrees pushed through the frontier give exactly `span_chain::window_root` of the epoch's 512 record-leaf roots.
    /// TWO-PARTY-REVIEWED: pure functions of public values (the combination every node and every merger computes); the two sides
    /// are the merger that states these values and the node that recomputes them, both through these one spellings.
    #[test]
    fn u1e_a_the_span_merge_values_bind_every_shard_slot_and_header() {
        let st = |j: u64| ShardSpanState { c: lanes(j), imt: (lanes(10 + j), j), g_epoch: lanes(20 + j), front: [lanes(30 + j); EPOCH_SPAN_LEVELS], spans: 3 };
        let states: Vec<ShardSpanState> = (0..4).map(st).collect();
        let g = combine(&states).expect("a power of two");
        assert_eq!(combine(&states), Some(g), "CALIBRATION: deterministic");
        let mut swapped = states.clone();
        swapped.swap(1, 2);
        assert_ne!(combine(&swapped), Some(g), "⛔ two shards' states swapped kept G: a state relabelled to another shard");
        for f in 0..4 {
            let mut m = states.clone();
            match f {
                0 => m[3].imt.1 += 1,
                1 => m[3].g_epoch[0] += Fa4::ONE,
                2 => m[3].front[4][0] += Fa4::ONE,
                _ => m[3].spans += 1,
            }
            assert_ne!(combine(&m), Some(g), "⛔ a shard's state field {f} changed kept G");
        }
        assert!(combine(&states[..3]).is_none(), "⛔ three shards combined");
        let heads: Vec<RecordHead> = (0..SPAN_FIXED_RECORDS as u64).map(head).collect();
        let h = headers_digest(&heads).expect("16 heads");
        assert!(headers_digest(&heads[..15]).is_none(), "⛔ 15 heads digested");
        let mut h2 = heads.clone();
        h2[7].payments = 31;
        assert_ne!(headers_digest(&h2), Some(h), "⛔ a record's payment count changed kept H");
        let io = span_merge_io(&g, &g, &h, &h, &h, 5, 4, 0);
        assert_ne!(span_merge_io(&g, &g, &h, &h, &h, 6, 4, 0), io, "⛔ another span kept the statement");
        assert_ne!(span_merge_io(&g, &g, &h, &h, &h, 5, 8, 0), io, "⛔ another width kept the statement");
        assert_ne!(span_merge_io(&g, &combine(&swapped).expect("4"), &h, &h, &h, 5, 4, 0), io, "⛔ another end kept the statement");
        assert_ne!(span_merge_io(&g, &g, &h, &g, &h, 5, 4, 0), io, "⛔ another combined epoch end kept the statement");
        assert_ne!(span_merge_io(&g, &g, &h, &h, &h, 5, 4, 1), io, "⛔ another epoch paying count kept the statement");
        // the frontier over 32 span subtrees IS the window tree over the 512 record-leaf roots
        let ls: Vec<Lanes> = (0..crate::span_chain::EPOCH_FIXED_RECORDS as u64).map(|r| lanes(1000 + r)).collect();
        let mut front = [zero(); EPOCH_SPAN_LEVELS];
        let mut root = None;
        for (s, chunk) in ls.chunks(SPAN_FIXED_RECORDS).enumerate() {
            let r = push_front(&mut front, s as u64, span_subtree(chunk).expect("16"));
            assert_eq!(r.is_some(), s + 1 == EPOCH_FIXED_SPANS, "⛔ the frontier completed at span {s}");
            root = root.or(r);
        }
        assert_eq!(root, crate::span_chain::window_root(&ls), "⛔ the frontier's root is not the window tree's");
    }

    /// ⭐ PILLAR 11 PIN (lane eco, 2026-12-06) — THE SPAN MERGER FAILS CLOSED AT EVERY DOOR IT OPENS WITH: the native reference
    /// [`verify_span_merged_native`], the merged-proof builder [`prove_span_merge_proof`], the tree [`prove_span_merge_tree`] and
    /// the flat merge [`prove_span_merge`] each refuse — no shards; a width that is not a power of two; states and proofs of
    /// different counts; states that are not `g_start`'s; a proof relabelled to another shard; a proof that does not verify
    /// (`step_shard`); a tree or a flat merge over a width that is not a power of two; a group or fan that is not a power of two
    /// (or a fan of one). A merge whose children carry no proof is NOT pinned here (it needs each child's real span root
    /// programs); it is part of the owed positive path below.
    /// NOT PROVEN HERE (owed, docs/PILLAR11-PROVER-PINS-DEEP-AUDIT-20261206.md "NOT PROVEN"): the POSITIVE path — k ≥ 2 real span proofs
    /// merged and verified by [`verify_span_merge_tree`]. No test or rig has ever run it (its one caller, the node's
    /// `span_prover.rs`, runs it only at k ≥ 2 shards; the 2-node rig and the live testnet run k = 1).
    /// TWO-PARTY-REVIEWED: refusals of one prover's inputs; the merger–node boundary is `verify_span_merge_tree` (owed above).
    #[test]
    fn pillar11_the_span_merger_fails_closed_at_every_door() {
        let st = |j: u64| ShardSpanState { c: lanes(j), imt: (lanes(10 + j), j), g_epoch: lanes(20 + j), front: [lanes(30 + j); EPOCH_SPAN_LEVELS], spans: 3 };
        let u32s = |l: &Lanes| -> [u32; RATE] { l.map(|x| p3_field::PrimeField32::as_canonical_u32(&x)) };
        let sp = |j: u32| SpanProof {
            span: 5,
            chain: (0..=2u64).map(|i| (u32s(&lanes(i)), (u32s(&lanes(50 + i)), i))).collect(),
            ts: (0..2u64).map(|r| u32s(&lanes(100 + r))).collect(),
            c_end: u32s(&lanes(999)),
            root: Vec::new(),
            parts: Vec::new(),
            shard: j,
            ls: Vec::new(),
            s_root: [0; RATE],
            paths: Vec::new(),
            i_close: [0; RATE],
            w_close: 0,
            cert_proofs: Vec::new(),
        };
        let heads: Vec<RecordHead> = (0..SPAN_FIXED_RECORDS as u64).map(head).collect();
        let sh: Vec<ShardHeads> = (0..4).map(|j| shard_heads_of(&heads, j).expect("16 heads")).collect();
        let states: Vec<ShardSpanState> = (0..4).map(st).collect();
        let proofs: Vec<SpanProof> = (0..4).map(sp).collect();
        let g = combine(&states).expect("four states");
        let e = lanes(77);
        // the native reference
        assert!(verify_span_merged_native(&g, &e, 5, &[], &[], &[]).is_none(), "⛔ no shards merged");
        assert!(verify_span_merged_native(&g, &e, 5, &states[..3], &proofs[..3], &sh[..3]).is_none(), "⛔ three shards merged");
        assert!(verify_span_merged_native(&g, &e, 5, &states[..2], &proofs, &sh).is_none(), "⛔ two states merged four proofs");
        assert!(verify_span_merged_native(&g, &e, 5, &states, &proofs, &sh[..2]).is_none(), "⛔ four proofs merged under two shards' heads");
        assert!(verify_span_merged_native(&lanes(7), &e, 5, &states, &proofs, &sh).is_none(), "⛔ states that are not g_start's merged");
        let mut relabelled = proofs.clone();
        relabelled.swap(0, 1);
        assert!(verify_span_merged_native(&g, &e, 5, &states, &relabelled, &sh).is_none(), "⛔ a proof relabelled to another shard merged");
        assert!(verify_span_merged_native(&g, &e, 5, &states, &proofs, &sh).is_none(), "⛔ span proofs that do not verify merged");
        // the merged-proof builder: the native reference first, so every refusal above is its own
        assert!(prove_span_merge_proof(5, &g, &e, &[], &[], &heads, None).is_none(), "⛔ a merged proof of no shards");
        assert!(prove_span_merge_proof(5, &lanes(7), &e, &states, &proofs, &heads, None).is_none(), "⛔ a merged proof from states that are not g_start's");
        assert!(prove_span_merge_proof(5, &g, &e, &states, &relabelled, &heads, None).is_none(), "⛔ a merged proof over a relabelled shard");
        assert!(prove_span_merge_proof(5, &g, &e, &states, &proofs, &heads, None).is_none(), "⛔ a merged proof over span proofs that do not verify");
        // the tree and the flat merge refuse a malformed WIDTH before any child is read, so the children here carry a stand-in
        // kind (`kid_of_heads` builds each span root's real programs: 60 s and more in a debug build, for refusals that never
        // reach them)
        let kids: Vec<SpanMergeKid<'static>> = (0..4)
            .map(|j| SpanMergeKid { kind: crate::tree_ssa::Kind::AbsenceWrap, claims: Vec::new(), proof: None, sp: None, state: None, heads: sh[j].clone(), has_paths: true })
            .collect();
        // CALIBRATION: these children's shape forms a kind at three shards as at two, so the flat merge's refusal below is its width's
        assert!(span_merge_kind(5, &kids[..3]).is_some() && span_merge_kind(5, &kids[..2]).is_some(), "CALIBRATION: the children's shape forms a kind");
        assert!(prove_span_merge_tree(5, &kids[..3], &heads, &e, 2, 2).is_none(), "⛔ a tree over three shards");
        assert!(prove_span_merge_tree(5, &kids, &heads, &e, 2, 1).is_none(), "⛔ a tree of fan one");
        assert!(prove_span_merge_tree(5, &kids, &heads, &e, 3, 2).is_none(), "⛔ a tree of groups of three");
        assert!(prove_span_merge(5, &[], &heads, &e).is_none(), "⛔ a flat merge of no shards");
        assert!(prove_span_merge(5, &kids[..3], &heads, &e).is_none(), "⛔ a flat merge of three shards");
    }
}
