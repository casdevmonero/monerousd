// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ SOLSTICE V2-h — THE SPAN PROVER (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md V2-h): a node that folds bodies proves
//! each span it folds and publishes the proof as a chain object (`Class::SpanProof`), so a node holding no body follows the chain
//! by `node::objects::span_proof_tx::apply_chain_span_proof`. BORROWED: Mina's snark workers — any node proves, every node
//! checks, the first carried proof wins (one per span is adopted, `Succinct::next_span`).
//!
//! FLOW: the canon step hands the prover each record's block (its fold items and its one root) in canonical order; at a span's
//! first record it keeps the chain value and a copy of the epoch tree; at its last it folds the span natively and proves it OFF
//! the fold thread (one span at a time; a span that arrives while one is proving is not proven here — another node's proof, or
//! none: the cash layer never waits on a proof, the succinct overlay only trails); a finished proof is published once its span
//! stands past the rewind depth (`apply_chain_span_proof`'s own rule).
//! SCALE: one span's inputs held (16 blocks' payment preimages and roots), one epoch-tree copy (≤ 16 MB) while a span proves, one
//! proof thread; nothing grows with height, nodes or the bonded set.
//! AI RESISTANT: (b) for liveness (an honest prover's work), (a) for soundness (every node verifies the proof it adopts).

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use usdm_agg::span_fold_ssa::{prove_span, BlockItems, SpanProof};
use usdm_decider::hiding_decider::Fa4;

type Lanes = [Fa4; 8];
type Root = Option<(usdm_agg::tree_ssa::Kind, Lanes, Vec<u8>)>;

/// The prover's state.
#[derive(Default)]
pub struct SpanProver {
    /// the span being gathered: (span, C at its start, the epoch tree at its start)
    open: Option<(u64, Lanes, Box<usdm_agg::epoch_imt::EpochImt>)>,
    blocks: Vec<BlockItems>,
    roots: Vec<Root>,
    busy: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// finished proofs: (span, the framed object bytes), published once past the rewind depth
    ready: std::sync::Arc<std::sync::Mutex<Vec<(u64, Vec<u8>)>>>,
    /// ⭐ SC5 — the shard chain this prover proves (0: the one chain), written into every proof it publishes
    shard: u32,
    /// ⭐ SPAN-ASSIGN (2026-11-27, docs/SOLSTICE-RECEIVE-DEEP-AUDIT-20261127.md SOL-RAM-1) — whether the span being gathered ends in a
    /// block THIS node produced (its last record's), set by `note`
    last_own: bool,
    /// ⭐ SPAN-ASSIGN — spans this node did not prove at their close (another node was assigned): their inputs, kept for the bounded
    /// fallback. O1-FOOTPRINT-REVIEWED: at most `SPAN_FALLBACK_HELD` spans (16 blocks' items and roots and one epoch-tree copy each).
    held: std::collections::VecDeque<(u64, Lanes, Box<usdm_agg::epoch_imt::EpochImt>, Vec<BlockItems>, Vec<Root>)>,
}

/// ⭐ SPAN-ASSIGN — a span not adopted by this many spans after its own is proven by every node that kept it (the bounded wait whose
/// expiry does the work: the succinct overlay never stops on an offline prover).
const SPAN_FALLBACK_AFTER: u64 = 2;
const SPAN_FALLBACK_HELD: usize = 2;

fn lanes_of_digest(d: &crate::spend_frontier::Digest4) -> Lanes {
    core::array::from_fn(|i| Fa4::from_u32(d[i] as u32))
}

impl SpanProver {
    /// ⭐ SC5 — a prover of shard `shard`'s chain.
    #[must_use]
    pub fn of_shard(shard: u32) -> Self {
        SpanProver { shard, ..Default::default() }
    }

    /// Record `index`'s block at the canon step, BEFORE it folds (`c_before` and `imt_before` are the chain value and the epoch
    /// tree it folds from). `items`/`root`: the block's fold items and its one root `(kind, io, node proof)`; `None` items end
    /// the span's gathering here (a block this node cannot lay as items is not proven by this node).
    /// ⭐ SPAN-ASSIGN (BORROWED: Mina's snark work, assigned, not raced): `own` = the record's block is one THIS node produced, and
    /// `adopted_next` = the next span the node's succinct state will adopt. The span is proven at its close only by the producer of
    /// its last block, so one node proves each span and a node's share is about 1/N of them (before: every node proved every span
    /// and all but one proof were discarded — a 5-8 GB peak on every node, MEASURED). Any other node keeps the span's inputs, and a
    /// span still not adopted `SPAN_FALLBACK_AFTER` spans later is proven by every node that kept it (NOTHING HALTS: an offline prover
    /// delays the succinct overlay by that bound, never for good; the cash layer never waits on a span proof).
    /// SCALE: a node proves ~1/N of the spans; it holds at most `SPAN_FALLBACK_HELD` spans' inputs, a constant.
    /// AI RESISTANT: (b) liveness — the assignment is a rule about whose work; every proof adopted is verified as before (a).
    pub fn note_assigned(&mut self, index: u64, c_before: &crate::spend_frontier::Digest4, imt_before: &usdm_agg::epoch_imt::EpochImt, items: Option<BlockItems>, root: Root, own: bool, adopted_next: u64) {
        self.last_own = own;
        self.note(index, c_before, imt_before, items, root);
        // the fallback: a held span the chain still has not adopted, two spans on, is proven here
        let span_len = crate::canon_carrier_core::SPAN as u64;
        let now_span = index / span_len;
        self.held.retain(|(s, ..)| *s >= adopted_next);
        if let Some(pos) = self.held.iter().position(|(s, ..)| now_span >= s + SPAN_FALLBACK_AFTER) {
            if !self.busy.load(std::sync::atomic::Ordering::Acquire) {
                if let Some((span, c, imt, blocks, roots)) = self.held.remove(pos) {
                    // DIGITAL-CASH-PRIVACY-REVIEWED: span numbers only.
                    eprintln!("[span-prover] span {span} not adopted by span {now_span}: proving it here (the bounded fallback)");
                    self.spawn_prove(span, c, imt, blocks, roots);
                }
            }
        }
    }

    pub fn note(&mut self, index: u64, c_before: &crate::spend_frontier::Digest4, imt_before: &usdm_agg::epoch_imt::EpochImt, items: Option<BlockItems>, root: Root) {
        let span_len = crate::canon_carrier_core::SPAN as u64;
        let span = index / span_len;
        if index % span_len == 0 {
            self.open = Some((span, lanes_of_digest(c_before), Box::new(imt_before.clone())));
            self.blocks.clear();
            self.roots.clear();
        }
        let Some((open_span, _, _)) = &self.open else { return };
        if *open_span != span || self.blocks.len() as u64 != index % span_len {
            self.open = None; // a gap (a restart mid-span, a rewind): gather again from the next span's first record
            return;
        }
        let Some(items) = items else {
            self.open = None;
            return;
        };
        self.blocks.push(items);
        self.roots.push(root);
        if self.blocks.len() as u64 == span_len {
            self.prove_off_thread();
        }
    }

    fn prove_off_thread(&mut self) {
        let Some((span, c, imt)) = self.open.take() else { return };
        let blocks = std::mem::take(&mut self.blocks);
        let roots = std::mem::take(&mut self.roots);
        // ⭐ SPAN-ASSIGN: only the producer of the span's last block proves it at its close; any other node keeps it for the fallback
        if !self.last_own {
            if self.held.len() >= SPAN_FALLBACK_HELD {
                self.held.pop_front();
            }
            self.held.push_back((span, c, imt, blocks, roots));
            return;
        }
        self.spawn_prove(span, c, imt, blocks, roots);
    }

    fn spawn_prove(&mut self, span: u64, c: Lanes, imt: Box<usdm_agg::epoch_imt::EpochImt>, blocks: Vec<BlockItems>, roots: Vec<Root>) {
        if self.busy.swap(true, std::sync::atomic::Ordering::AcqRel) {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a span number only.
            eprintln!("[span-prover] span {span} not proven here: the previous span is still proving");
            return;
        }
        let (busy, ready, shard) = (self.busy.clone(), self.ready.clone(), self.shard);
        // the simulation's per-thread arm (budget_clock::register_worker_inherit) rides onto the prover thread, as node.rs's part
        // threads take it; `None` outside a simulation, so a production spawn applies nothing (SPAN-DOUBLE, 2026-12-09)
        let inherited = crate::budget_clock::capture_worker_inherit();
        let spawned = std::thread::Builder::new().name("span-prover".into()).spawn(move || {
            crate::budget_clock::apply_worker_inherit(inherited);
            let t = std::time::Instant::now();
            let mut tree = *imt;
            let before = (tree.root(), tree.count());
            // ⛔ A-F192 (lane o1, 2026-12-01): which half failed is named. MEASURED (Solstice btc-bridge and eth-bridge laps, 7e05aabfb):
            // NO span was ever proven on real nodes (0 proven, 10 and 12 "the fold or its proof did not hold here" on the BTC lap's two
            // nodes), and the one line said neither which half nor how many blocks and roots the span held.
            let folded = usdm_agg::span_fold_ssa::fold_span_why(&c, &mut tree, &blocks);
            let fold_held = folded.is_ok();
            let why = folded.as_ref().err().copied().unwrap_or("");
            let out = folded.ok().and_then(|f| prove_span(&c, &before, &f, span, &roots)).map(|sp| SpanProof { shard, ..sp });
            match out.and_then(|sp| postcard::to_allocvec(&sp).ok()) {
                Some(bytes) => {
                    // DIGITAL-CASH-PRIVACY-REVIEWED: a span number, a size and a duration.
                    eprintln!("[span-prover] span {span} proven: {} bytes in {} ms", bytes.len(), t.elapsed().as_millis());
                    ready.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((span, crate::chain_object::frame(crate::chain_object::Class::SpanProof, &bytes)));
                }
                // DIGITAL-CASH-PRIVACY-REVIEWED: a span number and counts of blocks and of roots (public: the span's own size).
                // the fold's own preconditions (`span_fold_ssa::fold_span`): SPAN_FIXED_RECORDS whole records, the first aligned, each the
                // next index; a block's shape (an item with a repeated tag) is the rest
                None if !fold_held => eprintln!(
                    "[span-prover] ⛔ span {span}: the native fold did not hold here — {why} ({} block(s) of {}, first index {:?}, contiguous {}, {} with a root) in {} ms",
                    blocks.len(),
                    usdm_agg::span_chain::SPAN_FIXED_RECORDS,
                    blocks.first().map(|b| b.index),
                    blocks.windows(2).all(|w| w[1].index == w[0].index + 1),
                    roots.iter().filter(|r| r.is_some()).count(),
                    t.elapsed().as_millis()
                ),
                None => eprintln!(
                    "[span-prover] ⛔ span {span}: the fold held and its proof did not build ({} block(s), {} with a root) in {} ms",
                    blocks.len(),
                    roots.iter().filter(|r| r.is_some()).count(),
                    t.elapsed().as_millis()
                ),
            }
            busy.store(false, std::sync::atomic::Ordering::Release);
        });
        if spawned.is_err() {
            self.busy.store(false, std::sync::atomic::Ordering::Release);
        }
    }

    /// The finished proofs whose spans stand at least `depth` records under `canon_index` (to publish), removed from the list.
    pub fn take_publishable(&mut self, canon_index: u64, depth: u64) -> Vec<Vec<u8>> {
        let span_len = crate::canon_carrier_core::SPAN as u64;
        let mut r = self.ready.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (go, keep): (Vec<_>, Vec<_>) = r.drain(..).partition(|(s, _)| (s + 1) * span_len + depth <= canon_index);
        *r = keep;
        go.into_iter().map(|(_, b)| b).collect()
    }
}

/// A block's one root as the prover merges it: its kind, its io and its node proof; `None` for a block with no payments.
#[must_use]
pub fn root_of_block(block: &crate::block::Block) -> Root {
    let [root] = block.agg_tables.as_slice() else { return None };
    let np = postcard::from_bytes::<usdm_agg::tree_ssa::NodeProof>(root).ok()?;
    let counts = crate::block::block_part_counts(&block.header); // ⭐ SC3p
    if counts.iter().sum::<usize>() != np.payments {
        return None;
    }
    // ⛔ SPAN-TIED-ROOT (lane speed5-tests, 2026-12-09): the root's kind is the block door's (`node::solstice_root_proves`): a tied
    // block's root is the ties merged (`block_root_kind_tied`), every other the parts shape. MEASURED (the forged-proof netsim quick
    // proof, `[span-prove] ⛔ a merge of 2 did not prove: 0: kind stated Merge([…LeafCanon…]) vs node Merge([PartTieHeld(…)])`): this
    // read the parts kind for EVERY block, so a span holding one tied block (every block under SC9 padding with all parts full)
    // stated its root under a kind its own node proof is not, and the span's merge refused: the span never proved.
    let bind = block.header.solstice_ledger_bind as usize;
    let kind = if crate::node::root_is_tied(&block.header) {
        usdm_agg::tree_ssa::block_root_kind_tied(counts.len().max(1), bind, crate::block::tied_held(&block.header))?
    } else {
        usdm_agg::tree_ssa::block_root_kind_parts(&counts, bind)?
    };
    let io: Lanes = core::array::from_fn(|i| Fa4::from_u32(np.io[i]));
    let _ = io[0].as_canonical_u32();
    Some((kind, io, root.clone()))
}

/// A framed span proof as a pool transaction (the object lane's shape, as every framed object: no notes, no tags).
#[must_use]
pub fn span_proof_pq_tx(blob: Vec<u8>, stamp_bits: u32) -> crate::mempool::PqTx {
    let mut tx = crate::mempool::PqTx { fee_cm: [0u8; 32],
        clock_ms: 0,
        id: crate::mempool::PqTx::content_id(&blob),
        weight: blob.len() as u32,
        blob,
        nullifiers: Vec::new(),
        pow_stamp: 0,
        note_clues: Vec::new(),
        account_targets: Vec::new(),
        output_notes: Vec::new(),
        stake_notes: Vec::new(),
        bond_notes: Vec::new(),
        nullifier_witnesses: Vec::new(),
        nullifier_absence: Vec::new(),
        membership_carrier: Vec::new(),
        membership_leaf_commit: [0u8; 32],
        membership_tip: Vec::new(),
        membership_folded_through: 0,
        spend_or_decoy: Vec::new(),
        member_carrier: Vec::new(),
        member_tuple: Vec::new(),
        pair_notes: Vec::new(),
    };
    let mut s = 0u64;
    loop {
        tx.pow_stamp = s;
        if tx.stamp_work() >= stamp_bits {
            break;
        }
        s = s.wrapping_add(1);
    }
    tx
}

/// ⭐⭐ SOLSTICE U1e-d — THE SPAN MERGER (docs/SOLSTICE-AGGREGATE-DEEP-AUDIT-20261124.md U1e): a node that adopted EVERY shard's span
/// proof of a span (`apply_chain_span_proof`, each with the shard's start state captured before its step) proves the span-merge
/// tree over them off the fold thread and publishes it (`Class::SpanMerge`), so a node that follows the shards it does not custody
/// verifies ONE proof a span. BORROWED: Mina's snark workers, as the span prover — any node proves, every node checks, the first
/// carried merged proof wins (`MergedSpan::next_span`). One tree at a time: a span that completes while one proves is not proven
/// here (another node's, or none: the cash layer never waits on it; a node that verified every shard advances natively).
/// SCALE: the open span's k (start state, proof) pairs and at most `MERGER_SPANS` spans gathering — a named bound at the carried
/// width, held only by a node that already adopts every shard's proofs (the merger's role), never by a follower; one proving
/// thread. AI RESISTANT: (b) for liveness (an honest merger's work), (a) for soundness (every node verifies the root it adopts).
#[derive(Default)]
pub struct SpanMerger {
    /// per gathering span: (its width, the combined epoch chain at its start, one slot a shard)
    #[allow(clippy::type_complexity)]
    open: std::collections::BTreeMap<u64, (usize, Option<Lanes>, Vec<Option<(usdm_agg::span_merge::ShardSpanState, SpanProof)>>)>,
    busy: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ready: std::sync::Arc<std::sync::Mutex<Vec<(u64, Vec<u8>)>>>,
    /// ⭐ U1e-g — the last MERGE reshard: its record, the old width's ends there and the new width (proven beside its first span)
    reshard: Option<(u64, Vec<Lanes>, usize)>,
    /// ⭐⭐ U1e-d3b — the start states of the last span this merger gathered whole: the states `G` combines at that span, from which
    /// a node taking custody of a shard is served that shard's log₂ k siblings (`state_siblings_at`). One span kept (a merger's
    /// work is over every shard by its role; nothing more is held for this).
    last_starts: Option<(u64, Vec<usdm_agg::span_merge::ShardSpanState>)>,
}

/// The spans a merger gathers at once (a shard's proofs land in any order across shards). A constant.
pub const MERGER_SPANS: usize = 2;

impl SpanMerger {
    /// ⭐⭐ U1e-d3b — shard `j`'s siblings in `G` at the START of span `span` (the states this merger gathered for it), for a node
    /// taking custody of shard j (`span_merge::state_takes` against its merged state at that span). `None` when this merger did not
    /// gather that span whole.
    #[must_use]
    pub fn state_siblings_at(&self, span: u64, j: usize) -> Option<Vec<Lanes>> {
        let (s, states) = self.last_starts.as_ref()?;
        (*s == span).then(|| usdm_agg::span_merge::state_siblings(states, j)).flatten()
    }

    /// ⭐ U1e-g — note a MERGE reshard at record `index` (an epoch's first) from `old` ends to `to` shards; the merged proof of the
    /// epoch's first span carries its proof. One kept: the next reshard replaces it (an epoch apart at least).
    pub fn note_reshard(&mut self, index: u64, old: Vec<Lanes>, to: usize) {
        self.reshard = Some((index, old, to));
    }

    /// Offer shard `shard`'s adopted proof of `span` (width `k`) with its start state and the combined epoch chain at the span's
    /// start (`span_proof_tx::combined_before`). When every slot is held and the merger is free, the tree is proven off-thread
    /// with the span's record `heads`, from G = `combine` of the gathered start states (the merged state a follower holds at this
    /// span, whatever this node's own merged state reads now: merges are proven ahead of their adoption).
    #[allow(clippy::too_many_arguments)]
    pub fn offer(&mut self, span: u64, k: usize, shard: usize, start: usdm_agg::span_merge::ShardSpanState, sp: SpanProof, e_start: Option<Lanes>, heads: Option<Vec<usdm_agg::span_merge::RecordHead>>) {
        if k < 2 || shard >= k {
            return; // one shard: its own span proof is the whole span (a node verifies one proof either way)
        }
        if !self.open.contains_key(&span) {
            while self.open.len() >= MERGER_SPANS {
                let Some(oldest) = self.open.keys().next().copied() else { break };
                self.open.remove(&oldest);
            }
        }
        let slot = self.open.entry(span).or_insert_with(|| (k, None, vec![None; k]));
        if slot.0 != k {
            return;
        }
        if slot.1.is_none() {
            slot.1 = e_start;
        }
        slot.2[shard].get_or_insert((start, sp));
        if slot.2.iter().all(Option::is_some) {
            let Some((_, Some(e), slots)) = self.open.remove(&span) else { return };
            let Some(heads) = heads else { return };
            let slots: Vec<_> = slots.into_iter().flatten().collect();
            let starts: Vec<usdm_agg::span_merge::ShardSpanState> = slots.iter().map(|x| x.0.clone()).collect();
            let Some(g) = usdm_agg::span_merge::combine(&starts) else { return };
            self.last_starts = Some((span, starts));
            let span_len = crate::canon_carrier_core::SPAN as u64;
            let reshard = self.reshard.as_ref().filter(|(i, _, to)| *i == span * span_len && *to == k).map(|(i, old, _)| (old.clone(), *i));
            self.prove_off_thread(span, g, e, slots, heads, reshard);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn prove_off_thread(&mut self, span: u64, g: Lanes, e: Lanes, slots: Vec<(usdm_agg::span_merge::ShardSpanState, SpanProof)>, heads: Vec<usdm_agg::span_merge::RecordHead>, reshard: Option<(Vec<Lanes>, u64)>) {
        if self.busy.swap(true, std::sync::atomic::Ordering::AcqRel) {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a span number only.
            eprintln!("[span-merger] span {span} not merged here: the previous span is still merging");
            return;
        }
        let (busy, ready) = (self.busy.clone(), self.ready.clone());
        let spawned = std::thread::Builder::new().name("span-merger".into()).spawn(move || {
            let t = std::time::Instant::now();
            let (states, proofs): (Vec<_>, Vec<_>) = slots.into_iter().unzip();
            let rs = reshard.as_ref().map(|(old, i)| (old.as_slice(), *i));
            match usdm_agg::span_merge::prove_span_merge_proof(span, &g, &e, &states, &proofs, &heads, rs).and_then(|mp| postcard::to_allocvec(&mp).ok()) {
                Some(bytes) => {
                    // DIGITAL-CASH-PRIVACY-REVIEWED: a span number, a width, a size and a duration.
                    eprintln!("[span-merger] span {span} merged over {} shards: {} bytes in {} ms", proofs.len(), bytes.len(), t.elapsed().as_millis());
                    ready.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((span, crate::chain_object::frame(crate::chain_object::Class::SpanMerge, &bytes)));
                }
                None => eprintln!("[span-merger] ⛔ span {span}: the merge or its proof did not hold here"),
            }
            busy.store(false, std::sync::atomic::Ordering::Release);
        });
        if spawned.is_err() {
            self.busy.store(false, std::sync::atomic::Ordering::Release);
        }
    }

    /// The finished merged proofs (to publish), removed from the list. Every span offered here already stood past the rewind depth
    /// (its shard proofs were adopted under that rule).
    pub fn take_publishable(&mut self) -> Vec<Vec<u8>> {
        let mut r = self.ready.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        r.drain(..).map(|(_, b)| b).collect()
    }

    /// ⭐⭐ U1e-h (piece 3) — the MERGE reshard noted for `span` at width `k` (its old ends and record), for the subnet that proves
    /// that span's root.
    #[must_use]
    pub fn reshard_at(&self, span: u64, k: usize) -> Option<(Vec<Lanes>, u64)> {
        let span_len = crate::canon_carrier_core::SPAN as u64;
        self.reshard.as_ref().filter(|(i, _, to)| *i == span * span_len && *to == k).map(|(i, old, _)| (old.clone(), *i))
    }
}

/// The spans a subnet assembler keeps open at once (a member is asked for a span or two after its inputs land). A constant.
pub const SUBNET_SPANS: usize = 3;

/// One span the subnet assembler works on: its width, the combined epoch chain at its start, its record heads, shard 0's own
/// (start state, adopted proof) (shards ≥ 1 are read from the take ring), the group mates pulled from their subnets (the core,
/// then the proof), the members proven here or pulled, and the members a peer asked for that this node can prove.
#[derive(Default)]
struct SubSpan {
    k: usize,
    e_start: Option<Lanes>,
    heads: Option<Vec<usdm_agg::span_merge::RecordHead>>,
    zero: Option<(usdm_agg::span_merge::ShardSpanState, SpanProof)>,
    pulled_core: std::collections::BTreeMap<usize, usdm_agg::span_merge::ShardSpanState>,
    pulled_sp: std::collections::BTreeMap<usize, SpanProof>,
    members: std::collections::BTreeMap<(usize, usize), usdm_agg::span_merge::TreeMember>,
    wanted: std::collections::BTreeSet<(usize, usize)>,
}

/// ⭐⭐ SOLSTICE U1e-h (piece 3) — THE SUBNET ASSEMBLER (docs/SOLSTICE-AGGREGATE-DEEP-AUDIT-20261124.md U1e-h): at a width no node
/// custodies whole, the span-merge tree is proven member by member where its inputs already are. Member `(a, g)` (the `g`
/// consecutive shards from shard `a`, `a % g = 0`) is the job of shard `a`'s SUBNET (its custodians, `custody_run_of_onion`, the
/// public rule every peer computes): a GROUP (`g = MERGE_GROUP`) from its shards' start states and adopted span proofs — its own
/// shards from this node's take ring, a mate outside its run pulled from that mate's subnet (routes 5 and 6, the custody take's
/// own asks) — and a NODE from its `MERGE_FAN` children, the first its own (the same shard a), the others pulled from their
/// first shard's subnet (route 7, [`SubnetMerge::member_wire`]). The member covering every shard is the ROOT: shard 0's subnet
/// makes it the `Class::SpanMerge` object (`span_merge_proof_of_root`), checked against the merged G before it is published.
/// Within a subnet one LEADS each member (`Node::merge_leads`: the least rank of (span, a, g, onion key)); a custodian asked for a
/// member it can prove but does not hold proves it too (`wanted`), so a lead that is gone delays a member by one ask, never stops
/// it. BORROWED: Ethereum's attestation aggregation by subnet (a committee aggregates where its members' messages already are)
/// and Mina's snark work tree (any prover proves a member, every node checks the root).
/// SCALE: per open span (`SUBNET_SPANS`): the members this node leads — its custody run's (`count = ⌈k·r / mesh⌉`, constant as k
/// follows the mesh) plus one a level above it (log₂ k) — their pulled children (`MERGE_FAN − 1` each) and at most two pulled
/// group mates (a run's two edges); one proving thread. Nothing grows with height; per node the work is the custody run's, so
/// the tree's k − 1 members a span are spread over the mesh. Asks: 3 peers a missing input a pass (`request_subnet_merge`).
/// AI RESISTANT: (b) for liveness (honest custodians' work), (a) for soundness — every member's proof is verified in its parent's
/// circuit and the root by every node (`verify_span_merge_tree`); a wrong mate or member makes no root that verifies, and the
/// publisher refuses a root whose G is not the merged G it holds.
#[derive(Default)]
pub struct SubnetMerge {
    open: std::collections::BTreeMap<u64, SubSpan>,
    busy: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[allow(clippy::type_complexity)]
    done: std::sync::Arc<std::sync::Mutex<Vec<(u64, usize, usdm_agg::span_merge::TreeMember)>>>,
    /// members whose job did not prove: (span, a, g) — their pulled inputs are dropped and asked again
    failed: std::sync::Arc<std::sync::Mutex<Vec<(u64, usize, usize)>>>,
    ready: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

/// One input the assembler misses: shard `j`'s subnet is asked on `route` (5 a core, 6 a span proof, 7 a member) with `body`.
pub struct SubnetAsk {
    pub span: u64,
    pub k: usize,
    pub j: usize,
    pub route: u8,
    pub body: String,
}

impl SubnetMerge {
    /// Note shard `shard`'s adoption of `span` at width `k` (the subnet path runs only at k > `MERGE_GROUP`): the span is opened
    /// with its heads and start E, and shard 0's pair is kept (shards ≥ 1 sit in the take ring).
    #[allow(clippy::too_many_arguments)]
    pub fn note(&mut self, span: u64, k: usize, shard: usize, start: usdm_agg::span_merge::ShardSpanState, sp: &SpanProof, e_start: Option<Lanes>, heads: Option<Vec<usdm_agg::span_merge::RecordHead>>) {
        if k <= usdm_agg::span_merge::MERGE_GROUP || !k.is_power_of_two() || shard >= k {
            return;
        }
        if !self.open.contains_key(&span) {
            while self.open.len() >= SUBNET_SPANS {
                let Some(oldest) = self.open.keys().next().copied() else { break };
                self.open.remove(&oldest);
            }
        }
        let s = self.open.entry(span).or_insert_with(|| SubSpan { k, ..SubSpan::default() });
        if s.k != k {
            return;
        }
        if s.e_start.is_none() {
            s.e_start = e_start;
        }
        if s.heads.is_none() {
            s.heads = heads;
        }
        if shard == 0 {
            s.zero.get_or_insert_with(|| (start, sp.clone()));
        }
    }

    /// A member of `span` this node holds, in its wire form (route 7's answer); a member it can prove but does not hold is marked
    /// wanted (`may_prove`), so the next pass proves it.
    pub fn member_wire(&mut self, span: u64, a: usize, g: usize, may_prove: bool) -> Option<Vec<u8>> {
        let s = self.open.get_mut(&span)?;
        if let Some(m) = s.members.get(&(a, g)) {
            return postcard::to_allocvec(&m.to_wire()).ok();
        }
        if may_prove && g <= s.k && a % g == 0 && a < s.k {
            s.wanted.insert((a, g));
        }
        None
    }

    /// An answer pulled from a subnet: a mate's core (route 5), its span proof (6) or a member (7). Nothing is taken on the peer's
    /// word: a core and proof meet `step_shard`'s verify in `prove_group_of`, a member its parent's circuit.
    pub fn put(&mut self, ask: &SubnetAsk, a: usize, g: usize, bytes: &[u8]) {
        let Some(s) = self.open.get_mut(&ask.span) else { return };
        match ask.route {
            5 => {
                if let Some(st) = postcard::from_bytes::<crate::node::objects::span_proof_tx::TakeCore>(bytes).ok().filter(|c| c.next_span == ask.span).and_then(|c| c.state()) {
                    s.pulled_core.insert(ask.j, st);
                }
            }
            6 => {
                let sp = crate::chain_object::unframe(bytes).filter(|(c, _)| *c == crate::chain_object::Class::SpanProof).and_then(|(_, p)| postcard::from_bytes::<SpanProof>(p).ok());
                if let Some(sp) = sp.filter(|sp| sp.span == ask.span && sp.shard as usize == ask.j) {
                    s.pulled_sp.insert(ask.j, sp);
                }
            }
            7 => {
                if let Some(m) = postcard::from_bytes::<usdm_agg::span_merge::TreeMemberWire>(bytes).ok().and_then(usdm_agg::span_merge::TreeMember::of_wire).filter(|m| m.g == g) {
                    s.members.entry((a, g)).or_insert(m);
                }
            }
            _ => {}
        }
    }

    /// Move the members the proving thread finished into their spans.
    fn collect(&mut self) {
        let done: Vec<_> = self.done.lock().unwrap_or_else(std::sync::PoisonError::into_inner).drain(..).collect();
        for (span, a, m) in done {
            if let Some(s) = self.open.get_mut(&span) {
                s.wanted.remove(&(a, m.g));
                s.members.entry((a, m.g)).or_insert(m);
            }
        }
        let failed: Vec<_> = self.failed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).drain(..).collect();
        for (span, a, g) in failed {
            if let Some(s) = self.open.get_mut(&span) {
                for j in a..a + g {
                    s.pulled_core.remove(&j);
                    s.pulled_sp.remove(&j);
                }
                let c = g / usdm_agg::span_merge::MERGE_FAN;
                if g > usdm_agg::span_merge::MERGE_GROUP {
                    for i in 1..usdm_agg::span_merge::MERGE_FAN {
                        s.members.remove(&(a + i * c, c));
                    }
                }
            }
        }
    }

    /// The roots finished here, framed (to publish).
    pub fn take_publishable(&mut self) -> Vec<Vec<u8>> {
        self.ready.lock().unwrap_or_else(std::sync::PoisonError::into_inner).drain(..).collect()
    }
}

/// What a member's job needs, gathered: a group's (states, proofs) or a node's children.
enum MemberJob {
    Group(Vec<usdm_agg::span_merge::ShardSpanState>, Vec<SpanProof>),
    Node(Vec<usdm_agg::span_merge::TreeMember>),
}

impl crate::node::Node {
    /// Is shard `j` of `2^log` in this node's custody run (the subnet rule `part_subnet` applies to every peer)?
    fn subnet_in_run(&self, j: usize, log: u32) -> bool {
        let s = 1usize << log;
        let (start, count) = self.custodied_tag_shards(log);
        (j + s - start % s) % s < count
    }

    /// May this node prove member `(a, g)` of `span` when a parent asks for it (route 7)? Shard `a` is in its custody run at the
    /// span's width (the subnet the ask was sent to), and the span is open here.
    pub fn subnet_merge_may_prove(&self, span: u64, a: usize, g: usize) -> bool {
        let Some(k) = self.subnet_merge.open.get(&span).map(|s| s.k) else { return false };
        a < k && g <= k && a % g == 0 && self.subnet_in_run(a, k.trailing_zeros())
    }

    /// ⭐⭐ U1e-h (piece 3) — does this node LEAD member `(a, g)` of `span` within shard `a`'s subnet: its rank
    /// `blake3("MUSD-merge-lead-v1", span, a, g, onion key)` the least among the subnet's known peers (`peers`: each known peer's key
    /// and custody run at this width, walked once a pass)? A node with no onion (an in-process rig) leads every member of its run.
    /// SCALE: one comparison a known peer and one hash a subnet peer.
    fn merge_leads(&self, span: u64, a: usize, g: usize, k: usize, peers: &[(String, usize, usize)]) -> bool {
        let Some(own) = self.own_onion.as_deref().map(crate::node::part_fetch::onion_key) else { return true };
        let rank = |key: &str| -> [u8; 32] {
            let mut h = blake3::Hasher::new();
            h.update(b"MUSD-merge-lead-v1");
            h.update(&span.to_le_bytes());
            h.update(&(a as u64).to_le_bytes());
            h.update(&(g as u64).to_le_bytes());
            h.update(key.as_bytes());
            *h.finalize().as_bytes()
        };
        let mine = rank(&own);
        peers.iter().filter(|(key, start, count)| *key != own && (a + k - start % k) % k < *count).all(|(key, _, _)| rank(key) > mine)
    }

    /// ⭐⭐ U1e-h (piece 3) — ONE PASS of the subnet assembler: finished members are filed; then, in each open span, the members
    /// of this node's run it leads or was asked for, lowest level first, are gathered — the first whose inputs are all here is
    /// proven off-thread (one job at a time) and every missing input is returned as an ask of its subnet. A root (g = k) is
    /// turned into the merged proof and published only when its G is the merged G this node holds for that span (or the merged
    /// state is not there yet: every node verifies it on adoption). Off at a width a node custodies whole (the span merger proves
    /// that tree) and while parts are not sent by custody.
    pub fn subnet_merge_tick(&mut self) -> Vec<SubnetAsk> {
        self.subnet_merge.collect();
        if !usdm_ledger::chain_timing::PARTS_TO_CUSTODIANS {
            return Vec::new();
        }
        let (group, fan) = (usdm_agg::span_merge::MERGE_GROUP, usdm_agg::span_merge::MERGE_FAN);
        let spans: Vec<(u64, usize)> = self.subnet_merge.open.iter().map(|(s, x)| (*s, x.k)).collect();
        let mut asks = Vec::new();
        let mut job: Option<(u64, usize, usize, MemberJob)> = None;
        for (span, k) in spans {
            let log = k.trailing_zeros();
            let (start, count) = self.custodied_tag_shards(log);
            if count >= k {
                continue; // custodied whole: the span merger's tree
            }
            let mesh = self.visible_mesh_size();
            let peers: Vec<(String, usize, usize)> = self
                .known_peers()
                .into_iter()
                .map(|p| {
                    let key = crate::node::part_fetch::onion_key(&p.peer_id);
                    let (st, n) = Self::custody_run_of_onion(&key, log, mesh);
                    (key, st, n)
                })
                .collect();
            // the candidates, lowest level first: every member of this run's shards, then the left spine above it
            let mut cands: Vec<(usize, usize)> = Vec::new();
            let mut g = group;
            while g <= k {
                let mut seen = std::collections::BTreeSet::new();
                for i in 0..count {
                    let j = (start + i) % k;
                    let a = j - j % g;
                    if self.subnet_in_run(a, log) && seen.insert(a) {
                        cands.push((a, g));
                    }
                }
                g *= fan;
            }
            for (a, g) in cands {
                let Some(s) = self.subnet_merge.open.get(&span) else { break };
                if s.members.contains_key(&(a, g)) || !(s.wanted.contains(&(a, g)) || self.merge_leads(span, a, g, k, &peers)) {
                    continue;
                }
                if g == k && s.e_start.is_none() {
                    continue; // the root needs E at the span's start
                }
                let gathered = if g == group {
                    let (mut states, mut sps) = (Vec::with_capacity(g), Vec::with_capacity(g));
                    for j in a..a + g {
                        let own = if j == 0 {
                            s.zero.clone()
                        } else {
                            self.take_ring.get(j).and_then(|r| r.iter().find(|(c, _)| c.next_span == span)).and_then(|(c, blob)| {
                                let sp = crate::chain_object::unframe(blob).and_then(|(_, p)| postcard::from_bytes::<SpanProof>(p).ok())?;
                                Some((c.state()?, sp))
                            })
                        };
                        match own.or_else(|| Some((s.pulled_core.get(&j)?.clone(), s.pulled_sp.get(&j)?.clone()))) {
                            Some((st, sp)) => {
                                states.push(st);
                                sps.push(sp);
                            }
                            None => {
                                if !s.pulled_core.contains_key(&j) {
                                    asks.push(SubnetAsk { span, k, j, route: 5, body: format!("\"shard\":{j},\"span\":{span}") });
                                }
                                if !s.pulled_sp.contains_key(&j) {
                                    asks.push(SubnetAsk { span, k, j, route: 6, body: format!("\"shard\":{j},\"span\":{span}") });
                                }
                            }
                        }
                    }
                    (states.len() == g).then_some(MemberJob::Group(states, sps))
                } else {
                    let c = g / fan;
                    let kids: Vec<Option<usdm_agg::span_merge::TreeMember>> = (0..fan).map(|i| s.members.get(&(a + i * c, c)).cloned()).collect();
                    for (i, kid) in kids.iter().enumerate() {
                        if kid.is_none() && i > 0 {
                            let b = a + i * c;
                            asks.push(SubnetAsk { span, k, j: b, route: 7, body: format!("\"span\":{span},\"a\":{b},\"g\":{c}") });
                        }
                    }
                    kids.into_iter().collect::<Option<Vec<_>>>().map(MemberJob::Node)
                };
                if job.is_none() {
                    if let Some(x) = gathered {
                        job = Some((span, a, g, x));
                    }
                }
            }
        }
        if let Some((span, a, g, x)) = job {
            self.subnet_merge_spawn(span, a, g, x);
        }
        asks
    }

    fn subnet_merge_spawn(&mut self, span: u64, a: usize, g: usize, x: MemberJob) {
        let Some(s) = self.subnet_merge.open.get(&span) else { return };
        let (k, Some(heads)) = (s.k, s.heads.clone()) else { return };
        let e = s.e_start;
        if self.subnet_merge.busy.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        let reshard = (g == k).then(|| self.span_merger.reshard_at(span, k)).flatten();
        let merged_g = self.succinct.merged.as_ref().filter(|m| m.next_span == span && m.k == k as u64).map(|m| m.g);
        let (busy, done, failed, ready) = (self.subnet_merge.busy.clone(), self.subnet_merge.done.clone(), self.subnet_merge.failed.clone(), self.subnet_merge.ready.clone());
        let spawned = std::thread::Builder::new().name("subnet-merge".into()).spawn(move || {
            let t = std::time::Instant::now();
            let zero: Lanes = [Fa4::ZERO; 8];
            let member = match x {
                MemberJob::Group(states, sps) => usdm_agg::span_merge::prove_group_of(span, k, a, &states, &sps, &heads),
                MemberJob::Node(kids) => usdm_agg::span_merge::prove_span_node(span, k, &kids, &heads, e.as_ref().unwrap_or(&zero)),
            };
            match member {
                Some(m) if m.g == k => {
                    let ok_g = merged_g.map_or(true, |mg| mg == m.vals.gs.map(|x| x.as_canonical_u32()));
                    let rs = reshard.as_ref().map(|(old, i)| (old.as_slice(), *i));
                    match e.filter(|_| ok_g).and_then(|e| usdm_agg::span_merge::span_merge_proof_of_root(span, k, &m, &e, rs)).and_then(|mp| postcard::to_allocvec(&mp).ok()) {
                        Some(bytes) => {
                            // DIGITAL-CASH-PRIVACY-REVIEWED: a span number, a width, a size and a duration.
                            eprintln!("[subnet-merge] span {span} root over {k} shards: {} bytes in {} ms", bytes.len(), t.elapsed().as_millis());
                            ready.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(crate::chain_object::frame(crate::chain_object::Class::SpanMerge, &bytes));
                        }
                        None => eprintln!("[subnet-merge] ⛔ span {span}: the root's G is not the merged G held here, or its proof did not form"),
                    }
                    done.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((span, a, m));
                }
                Some(m) => {
                    // DIGITAL-CASH-PRIVACY-REVIEWED: a span number, a member's place and size, a duration.
                    eprintln!("[subnet-merge] span {span} member ({a}, {g}) in {} ms", t.elapsed().as_millis());
                    done.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((span, a, m));
                }
                None => {
                    eprintln!("[subnet-merge] ⛔ span {span} member ({a}, {g}): its inputs did not prove (pulled inputs asked again)");
                    failed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((span, a, g));
                }
            }
            busy.store(false, std::sync::atomic::Ordering::Release);
        });
        if spawned.is_err() {
            self.subnet_merge.busy.store(false, std::sync::atomic::Ordering::Release);
        }
    }
}

#[cfg(test)]
mod merger_tests {
    use super::*;
    use std::sync::atomic::Ordering::SeqCst;

    /// PILLAR 11 (S-UNTESTED, lane speed5-tests, 2026-12-10): the span merger proves ONE span at a time, off the node's thread, and a
    /// merge that does not hold frees the merger and publishes nothing. While a merge runs the next is not started (the flag is left
    /// to that merge); once it is free a merge starts, and a merge of no shard (`verify_span_merged_native` refuses k = 0 at once)
    /// ends with the flag cleared and nothing ready, so the next span is merged. Every state asserted on one merger.
    /// TWO-PARTY-REVIEWED: the merged proof's reader is every node's adoption of the span root (`span_merge::verify_*`, its own
    /// tests); this pins the merger's one-thread rule only.
    #[test]
    fn a_span_merge_runs_one_at_a_time_and_a_merge_that_does_not_hold_frees_the_merger() {
        let mut m = SpanMerger::default();
        let zero: Lanes = Default::default();
        m.busy.store(true, SeqCst);
        m.prove_off_thread(7, zero, zero, Vec::new(), Vec::new(), None);
        assert!(m.busy.load(SeqCst), "a merge already running: the next is not started and the running one keeps the merger");
        m.busy.store(false, SeqCst);
        m.prove_off_thread(7, zero, zero, Vec::new(), Vec::new(), None);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while m.busy.load(SeqCst) && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!m.busy.load(SeqCst), "⛔ a merge that ended left the merger busy: no later span would ever be merged");
        assert!(m.take_publishable().is_empty(), "a merge whose proof does not hold publishes nothing");
    }
}
