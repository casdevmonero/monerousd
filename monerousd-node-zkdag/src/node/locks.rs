// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! ⭐ PAYMENT LOCKS, THE NODE'S HALF (docs/CHAIN-SPEED-ROOT-SPEC-20261110.md §11, stage 1; `crate::spend_lock`):
//! which pool payments a validator may lock, the door a received lock enters, and how much stake has locked a payment.
//!
//! ⛔ STAGE 1 CHANGES NO CONSENSUS RULE. Nothing in the fold, the block doors or the pool's admission reads the lock
//! book. It is this node's count of signatures it verified, shown to its own wallet as "how much stake has locked this
//! payment" — never as "final" (§11.5: that word needs stages 3 and 4).

use super::*;
use crate::spend_lock::{LockCandidate, SpendLock, MAX_TAGS};

/// Verified locks this node cannot count yet: the payment has not reached its pool (a 5 KB lock outruns a 414 KB
/// payment), or its own fold has not reached the payment's anchor (the signer folded that step first).
/// A fixed ring. When it is full, the validator holding the most entries gives up its oldest, so one bonded key's
/// flood displaces only that key's own locks.
pub const LOCK_EARLY_MAX: usize = 256;
/// What the lock door and the book's tick did, by kind, since this process started ([`Node::lock_door_tally`]).
pub const LOCK_DOOR_KINDS: usize = 11;
/// The tally's rows, in the order the pool page prints them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoorTally {
    Counted = 0,
    Early = 1,
    Duplicate = 2,
    RefusedShape = 3,
    RefusedExpired = 4,
    RefusedNoStake = 5,
    RefusedLifetime = 6,
    RefusedSignature = 7,
    CountedFromEarly = 8,
    DroppedLifetime = 9,
    GaveWay = 10,
}
/// Statements the book counts at once. The book holds locks only for payments in this node's own pool and is cut back
/// to them on every tick; this is the hard ceiling beside that rule.
pub const LOCK_BOOK_MAX: usize = 4096;
/// ⭐⭐ LF-2: this node's own locks kept after their payments left its pool, until each expires (`lock_book_tick`), for a payee that
/// asks after the payment was laid. A ring: a full one drops its oldest. ≈ 1,024 × 5.3 KB ≈ 5.4 MB at most, f(fixed constants).
pub const OWN_LOCKS_KEPT_MAX: usize = 1024;
/// ⭐⭐ LF-2: the most notes one `final_by_certificate` call names (a wallet's unfinal notes; the rest wait for its next poll).
pub const FINAL_ASK_MAX: usize = 64;
/// ⭐⭐ FIN-ASK-HUB — the statements a hub holds members' locks for (≈ 32 s at a hub's P2 rate of ≈ 3.9 payments/s, past its collects'
/// 10 s hold). O1-FOOTPRINT-REVIEWED: bounded by protocol constant (128 × FIN_COMMITTEE_C locks of ≈ 5.3 KB, ≤ ≈ 43 MB).
pub const HUB_LOCK_STATEMENTS: usize = 128;

/// ⭐⭐ FIN-FOLD-WINDOW Δ — the chain levels above a folding step its look-ahead reads (a certificate published on a conflict is
/// carried within a couple of blocks: the pool to the next template). Settlement of an UNCERTIFIED payment trails the fold root by
/// these levels; a certified one is final at its certificate (P9).
pub const FIN_WINDOW_LEVELS: usize = 4;

/// ⭐⭐ FIN-CERT-LIST — an output commitment's lanes, exactly as the fold reads a payment's output (`spend_frontier::cm_bytes_to_root`
/// then one field element a word: `gate_trace::note_spend_statement`'s `to_f`).
pub fn cm_lanes(cm: &[u8; 32]) -> Option<[usdm_decider::hiding_decider::Fa4; 8]> {
    let d = crate::spend_frontier::cm_bytes_to_root(cm)?;
    Some(core::array::from_fn(|i| <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::from_u64(d[i])))
}
/// The widest ML-DSA-65 key and signature a lock may carry (FIPS 204: 1,952 and 3,309 bytes).
const LOCK_PUBKEY_MAX: usize = 1952;
const LOCK_SIG_MAX: usize = 3309;
/// ⭐ CERT-SETTLE-CARRY C7 — the blue levels a block's certified-output window reaches back: the record path's own wait (fold
/// `RECORD_FOLD_DEPTH_DEFAULT` + settle `SPEND_ANCHOR_DEPTH`), since an output older than that is spent through its record.
pub const CERT_WINDOW_LEVELS: u64 = crate::params::RECORD_FOLD_DEPTH_DEFAULT + crate::node::SPEND_ANCHOR_DEPTH;

/// What the lock door did with one lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockOutcome {
    /// Fresh, verified, and its payment is in this node's pool: counted.
    Counted,
    /// Fresh and verified, and not countable yet: its payment is not in this node's pool, or this node's fold has not
    /// reached the payment's anchor. Kept in the early ring and counted by the book's tick once both are here.
    Early,
    /// This validator's lock on this statement is already held.
    Duplicate,
    /// Refused (malformed, expired, a signature that does not verify, a key with no stake, an expiry that is not the
    /// held payment's).
    Refused,
}

impl LockOutcome {
    /// Does this node pass the lock on? Only a fresh, verified one — never a duplicate, never a refusal.
    #[must_use]
    pub fn relays(self) -> bool {
        matches!(self, LockOutcome::Counted | LockOutcome::Early)
    }
}

impl Node {
    /// The statement and locked tags of a pool payment, or `None` for an object that is not a note spend (stage 1 locks
    /// payments only).
    /// ONE SPELLING with the block: a stated spend has TWO real tags, its nullifier and its claim tag (DB-329 §7e; the
    /// rest of its constant-width tag set is cover), and a block publishes exactly `(nullifier, tag1, out0, out1)` for it
    /// (`member_transition::stated_spend_rows`, the list `respend_items` reads at the fold). The statement is those four
    /// values, so the lock a validator signs over a pool payment and the spend a block later carries are compared
    /// like for like, with no knowledge of which other cells are cover.
    pub fn lock_statement_of(tx: &PqTx) -> Option<([u8; 32], Vec<[u8; 32]>)> {
        let st = Self::spend_tuple_of(tx)?;
        Some(Self::lock_statement_of_tuple(&st))
    }

    /// [`Self::lock_statement_of`] from the four values themselves (what a block's stated-spend row carries).
    pub fn lock_statement_of_tuple(st: &crate::note_transition::SpendTuple) -> ([u8; 32], Vec<[u8; 32]>) {
        let tags = vec![st.nullifier, st.tag1];
        debug_assert!(tags.len() <= MAX_TAGS);
        (crate::spend_lock::statement_of(&tags, &st.out0_cm, &st.out1_cm), tags)
    }

    /// ⭐⭐ FIN-FOLD-WINDOW-FILL (lane speed5-b4, 2026-11-25) — THE PAYMENT TAGS OF `block` A CARRIED LOCK CERTIFICATE BINDS TO ANOTHER
    /// PAYMENT, as the fold's lanes (`BlockItems::certified_elsewhere`): for each tree-form payment, its two tags
    /// `[nullifier, tag1]` (`lock_statement_of`, the spelling a lock signs) against the certified ring's `(tag, statement)` rows; a
    /// row whose statement is not this payment's own names the tag, laid from the payment's preimage at the slot the fold reads it
    /// (`SPEND_BIND_OFFSETS`: nf then t1, `BlockItems::from_payments`). ONE set the canon step folds by, the span prover proves and
    /// the record's head states, so the three never part.
    /// What it reads: the ring holds certificates carried at or below the fold step (filled at their carrier's fold); the
    /// look-ahead half of the window, `(B, B + Δ]` on the selected chain (design §9.25 FIN-FOLD REFINED), is the next piece of the
    /// row and reads nothing here yet.
    /// What protects it (AI RESISTANT a): each ring row is a certificate verified at its fold against its height's committee; the
    /// comparison is equality of two digests. SCALE: two ring scans a payment, the ring a constant of the window.
    /// ⭐⭐ FIN-CERT-CARRIED — THE ONE VERIFY of a carried lock certificate (the bond lane's fold door and the fold window's
    /// look-ahead read the same): one canonical certificate, its committee at `height` (`lock_committee_at`), every lock's
    /// ML-DSA-65 signature, 2/3 of the committee's weight, unexpired. `Ok((statement, tags))` or why it was refused (no key or tag in
    /// the text).
    pub fn verify_carried_lock_cert(&self, blob: &[u8], height: u64) -> Result<([u8; 32], Vec<[u8; 32]>, [u8; 32]), String> {
        let Some(c) = crate::chain_object::unframe(blob).and_then(|(_, p)| crate::spend_lock::LockCertificate::from_wire(p)) else {
            return Err("not one canonical certificate".into());
        };
        if c.tags.is_empty() {
            return Err("no tags".into());
        }
        let committee = self.lock_committee_at(&c.tags[0], height);
        let total: u128 = committee.iter().map(|(_, w)| *w).sum();
        let weight_of = |v: &[u8; 32]| committee.iter().find(|(id, _)| id == v).map_or(0, |(_, w)| *w);
        let genesis = self.params().genesis_parity_commit.clone();
        let vote_key_of = |v: &[u8; 32]| self.validators.vote_key_of(v);
        match c.verify(&genesis, self.lock_fold_step(), self.finality_verifier.as_ref(), &vote_key_of, &weight_of, total) {
            Ok(statement) => Ok((statement, c.tags, c.out0_cm)),
            Err(why) => Err(format!("{why:?}")),
        }
    }

    /// ⭐⭐ FIN-FOLD-WINDOW LOOK-AHEAD (design §9.25 FIN-FOLD REFINED; FIN-PROMISE-FOLD P3) — load the window ABOVE the chain block
    /// being folded: every block of `window` (the unfolded blocks in the past of the chain block Δ levels up, all below the fold
    /// root, so every node folding this step reads the same set) gives its carried certificates (verified by the one door) and its
    /// payments' statements (carried). The canon step reads them beside the ring (`certified_elsewhere_of`). SCALE: the window is
    /// Δ chain levels × the DAG width, a constant; a certificate is verified once a window it sits in (certificates ride only a
    /// conflict, FIN-CERT-DIRECT D5).
    pub fn load_fin_lookahead(&mut self, window: &[crate::block::BlockId]) {
        self.fin_ahead_certs.clear();
        self.fin_ahead_statements.clear();
        for id in window {
            // ⭐ LOOKAHEAD-IN-PLACE (lane speed5-tests, 2026-12-11): the window's blocks are read in place (`with_full_block`, the one
            // decider of a held body), taking only their carried certificates and payment statements; a whole block was cloned
            // each window block each fold step. MEASURED why (`sample` of the ecosystem run on bf4348524): `Block::clone` under
            // `full_block_by_id` was the broadest copy cost of the network quick proofs, 144 of its 246 samples from here.
            let Some((certs, statements)) = self.with_full_block(id, |blk| {
                let (entries, _) = Self::bond_set_entries(&blk.bond_set);
                let certs: Vec<Vec<u8>> = entries
                    .into_iter()
                    .flatten()
                    .filter(|tx| matches!(crate::chain_object::unframe(&tx.blob), Some((crate::chain_object::Class::LockCert, _))))
                    .map(|tx| tx.blob)
                    .collect();
                let statements: Vec<[u8; 32]> = blk
                    .tx_bodies
                    .iter()
                    .filter_map(|raw| crate::chain_object::decode_exact::<PqTx>(raw))
                    .filter_map(|tx| Self::lock_statement_of(&tx).map(|(s, _)| s))
                    .collect();
                (certs, statements)
            }) else {
                continue;
            };
            let height = self.relay.dag().get(id).map_or(0, |n| n.blue_score);
            for blob in certs {
                if let Ok((statement, tags, out0)) = self.verify_carried_lock_cert(&blob, height) {
                    for t in tags {
                        self.fin_ahead_certs.push((t, statement));
                    }
                    self.cert_out0.insert(statement, out0);
                }
            }
            self.fin_ahead_statements.extend(statements);
        }
    }

    /// ⭐⭐ FIN-PROMISE-FOLD (P3) — file the statements of `block`'s payments as carried at `score` (the canon step, BEFORE its
    /// certified set is read, so a certified payment in the same block counts), keeping the last `MERGEABLE_DEPTH` levels.
    pub fn note_carried_statements(&mut self, block: &crate::block::Block, score: u64) {
        for raw in &block.tx_bodies {
            let Some(tx) = crate::chain_object::decode_exact::<PqTx>(raw) else { continue };
            if let Some((s, _)) = Self::lock_statement_of(&tx) {
                self.carried_statements.push_back((score, s));
            }
        }
        let floor = score.saturating_sub(crate::dag::MERGEABLE_DEPTH);
        while self.carried_statements.front().is_some_and(|(h, _)| *h < floor) {
            self.carried_statements.pop_front();
        }
    }

    /// ⭐⭐ FIN-CERT-LIST — RECORD B'S CERTIFIED LIST FOR SHARD `shard`, the same on every node (a follower that holds no body of the
    /// shard included): every certificate row of the window whose tag is the shard's — the ring's rows carried at blue scores in
    /// `[score − MERGEABLE_DEPTH, score]` and the look-ahead's — whose own payment is carried, as `(tag lanes, its first-output leaf)`,
    /// sorted by tag. It depends on no payment of the record: a listed tag nobody spends is idle in the rows, so a follower states
    /// the same list as the custodian with no body. Lanes are the fold's own reading of a digest (`cm_lanes`).
    pub fn certified_list_for(&self, shard: usize, score: u64) -> Vec<([usdm_decider::hiding_decider::Fa4; 8], [usdm_decider::hiding_decider::Fa4; 8])> {
        if self.certified_ring.is_empty() && self.fin_ahead_certs.is_empty() {
            return Vec::new();
        }
        let floor = score.saturating_sub(crate::dag::MERGEABLE_DEPTH);
        let carried = |s: &[u8; 32]| self.carried_statements.iter().any(|(_, cs)| cs == s) || self.fin_ahead_statements.contains(s);
        let rows = self
            .certified_ring
            .iter()
            .filter(|(h, _, _)| *h >= floor && *h <= score)
            .map(|(_, t, s)| (*t, *s))
            .chain(self.fin_ahead_certs.iter().copied());
        let mut out: Vec<([u8; 32], [usdm_decider::hiding_decider::Fa4; 8], [usdm_decider::hiding_decider::Fa4; 8])> = Vec::new();
        for (t, s) in rows {
            if self.tag_shard(&t) != shard || !carried(&s) {
                continue;
            }
            let (Some(tl), Some(leaf)) = (cm_lanes(&t), self.cert_out0.get(&s).and_then(cm_lanes)) else { continue };
            if !out.iter().any(|(_, a, b)| *a == tl && *b == leaf) {
                out.push((t, tl, leaf));
            }
        }
        out.sort_by_key(|x| (x.0, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeField32>::as_canonical_u32(&x.2[0])));
        out.into_iter().map(|(_, a, b)| (a, b)).collect()
    }

    /// THE LOCK CLOCK every reader of a lock's expiry compares with. Before the constant chain: this node's newest fold step (the
    /// ordinal its anchor ring ends at); `0` before its first fold.
    /// ⛔⛔ CANON-LOCK-CLOCK (A-F179, lane o1, 2026-12-01): under `canon_live` the clock is the OPEN EPOCH (`canon_index / EPOCH`) and a
    /// payment's lock expires when its stated epoch closes ([`Self::lock_expiry_of`] = epoch + 1): the spend itself is admissible only
    /// while that epoch is open ("the spend's epoch has closed: its wallet re-proves it"), so a promise past it protects nothing, and
    /// every reader (certificate verify, lock ingest, the book's prune, the guard, the ask window, the validators' candidates) keeps its
    /// one comparison `expiry <= clock` = "the spend's epoch closed". MEASURED why: under the constant chain a spend carries no member
    /// leg, so the member-anchor expiry was always `None` — no payment ever asked for locks and run 17 read "FINAL … not within 300 s".
    pub fn lock_fold_step(&self) -> u64 {
        if crate::canon_chain::canon_live() {
            return self.canon_index / crate::canon_carrier_core::EPOCH as u64;
        }
        self.spine_recent_roots.back().map_or(0, |(o, _)| *o)
    }

    /// The lock clock value at which `tx`'s lock expires. Before the constant chain: its member anchor's step plus the ring's length
    /// (`None` when this node's ring does not hold the anchor). ⛔ CANON-LOCK-CLOCK: under `canon_live`, the epoch after the one the spend
    /// STATES (`canon_chain::stated_epoch`, the epoch its tag was proven for) — a function of the transaction alone, so every node and
    /// every validator computes one expiry for one statement.
    pub fn lock_expiry_of(&self, tx: &PqTx) -> Option<u64> {
        if crate::canon_chain::canon_live() {
            return Some(crate::canon_chain::stated_epoch(tx).saturating_add(1));
        }
        let t = crate::member_transition::read_tuple(&tx.member_tuple)?;
        let step = self.spine_recent_roots.iter().find(|(_, r)| *r == t.anchor).map(|(o, _)| *o)?;
        Some(step.saturating_add(self.anchor_ring_len() as u64))
    }

    /// ⛔ CANON-LOCK-CLOCK — may a lock with `expiry` be signed at clock `now`? Before the constant chain: the expiry lies in the anchor ring's
    /// window `[now + ring/2, now + ring]` (a promise never outlives its payment's anchor, and has half the ring to enter a final block).
    /// Under `canon_live`: the payment's stated epoch is the OPEN one (`expiry == now + 1`) — one epoch is the whole lifetime a spend has.
    #[must_use]
    pub fn lock_expiry_signable(&self, expiry: u64, now: u64) -> bool {
        if crate::canon_chain::canon_live() {
            return expiry == now.saturating_add(1);
        }
        let ring = self.anchor_ring_len() as u64;
        expiry >= now.saturating_add(ring / 2) && expiry <= now.saturating_add(ring)
    }

    /// Does `voter` weigh on finality at the height this node can judge now? (An unbonded key signs nothing.)
    /// ⭐⭐ FIN-LOCK-MERGE (design §9.25, §9.25b) — is `me` in the current epoch's lock committee for `tag`'s shard? The committee is
    /// `ValidatorSet::lock_committee` over `roster_at(epoch)` (the epoch of this node's tip), seeded by the selected-chain block at
    /// epoch_start − D (PoW-bound; the same on every node holding the chain), of fixed size `FIN_COMMITTEE_C`. A node without a
    /// tip or a seed block holds no committee seat. SCALE: O(roster log roster) a call, f(the bonded set), never f(height).
    pub fn lock_committee_holds(&self, me: &[u8; 32], tag: &[u8; 32]) -> bool {
        self.lock_committee_of(tag).iter().any(|(id, _)| id == me)
    }

    /// FIN-CERT — the current epoch's lock committee of `tag`'s shard, with each member's weight (empty without a tip or a seed
    /// block). The ONE derivation the lock tick and the lock readout share.
    pub fn lock_committee_of(&self, tag: &[u8; 32]) -> Vec<([u8; 32], u128)> {
        let Some(tip_blue) = self.selected_tip().and_then(|t| self.dag().get(&t).map(|n| n.blue_score)) else { return Vec::new() };
        self.lock_committee_at(tag, tip_blue)
    }

    /// FIN-CERT-CARRIED — the lock committee of `tag`'s shard for the epoch holding height `h` (the fold judges a carried
    /// certificate at its carrying block's height: one function of the chain, never of this node's tip).
    pub fn lock_committee_at(&self, tag: &[u8; 32], h: u64) -> Vec<([u8; 32], u128)> {
        self.lock_committee_of_shard_at(self.tag_shard(tag) as u32, h)
    }

    /// The lock committee of SHARD `shard` for the epoch holding height `h` ([`Self::lock_committee_at`]'s one rule, by shard).
    pub fn lock_committee_of_shard_at(&self, shard: u32, h: u64) -> Vec<([u8; 32], u128)> {
        let start = crate::validator::epoch_start(h);
        let epoch = start / crate::validator::FINALITY_JAIL_EPOCH_LEVELS;
        let Some((seed, _)) = self.selected_chain_block_at(start.saturating_sub(crate::params::FINALITY_SEAT_ACTIVATION_DELAY)) else {
            return Vec::new();
        };
        let roster = self.validators.roster_at(epoch);
        crate::validator::ValidatorSet::lock_committee(&roster, seed.as_bytes(), shard, crate::validator::FIN_COMMITTEE_C)
    }

    /// ⭐ CERT-SETTLE-CARRY C7/T3 — THE UNFOLDED WINDOW OF BLOCK `x` as the rows the tail's `W` is hashed from
    /// (`usdm_agg::span_chain::block_window_root`): every block in `x`'s PAST whose blue score is within [`CERT_WINDOW_LEVELS`] of `x`'s (a
    /// function of `x`'s past alone, so every node holding it derives the same set, never of a node's fold cursor), each with the root of
    /// its published payment outputs in a record's leaf shape (`span_chain::block_outputs_root`). `applied` (the fold) makes every output no
    /// held canonical record carries dead (its payment lost). `None` when a block of the window is held without its body or the window
    /// passes its bound (the spend then waits for the record path; NOTHING HALTS).
    /// SCALE: the blocks of at most `CERT_WINDOW_LEVELS` blue levels, a constant of the protocol, never f(height); one leaf tree a block.
    /// cons: none on state (nothing is kept).
    pub fn cert_window_rows(&self, x: &crate::block::BlockId, applied: bool) -> Option<Vec<([u8; 32], usdm_agg::absence_ssa::Lanes)>> {
        self.cert_window_blocks(x)?
            .into_iter()
            .map(|(id, raw)| {
                let outs: Vec<usdm_agg::absence_ssa::Lanes> = raw.iter().map(crate::canon_chain::to_lanes).collect();
                let flags: Vec<bool> = raw.iter().map(|o| applied && !self.output_recorded(o)).collect();
                let dead_set: Vec<usdm_agg::absence_ssa::Lanes> = outs.iter().zip(&flags).filter(|(_, d)| **d).map(|(o, _)| *o).collect();
                usdm_agg::span_chain::block_outputs_root(&outs, &|l| dead_set.contains(l)).map(|r| (id, r))
            })
            .collect()
    }

    /// ⛔ WINDOW-OF-X0 + PRIV-L3 PAD-STATEMENT (lane o1, 2026-12-01) — THE WINDOW ANCHOR this node serves a wallet now (`/canon/window`)
    /// and a pad states when it draws no real send's statement: the NEWEST selected-chain block whose window builds WHOLE here (its
    /// blocks with bodies, [`Self::cert_window_blocks`], and its rows), walking down the selected-parent chain at most 8 steps; with
    /// those blocks' outputs and rows. One rule for both, so a pad's anchor is the one a wallet would state this moment. `None` when
    /// no block within the steps builds (the route answers NO_WINDOW; a pad names the empty window). SCALE: ≤ 8 window builds.
    #[allow(clippy::type_complexity)]
    pub fn served_window_anchor(
        &self,
    ) -> Option<(crate::block::BlockId, Vec<([u8; 32], Vec<crate::spend_frontier::Digest4>)>, Vec<([u8; 32], usdm_agg::absence_ssa::Lanes)>)> {
        self.window_anchor_from_whole(self.selected_tip()?)
    }

    #[allow(clippy::type_complexity)]
    fn window_anchor_from_whole(
        &self,
        start: crate::block::BlockId,
    ) -> Option<(crate::block::BlockId, Vec<([u8; 32], Vec<crate::spend_frontier::Digest4>)>, Vec<([u8; 32], usdm_agg::absence_ssa::Lanes)>)> {
        let mut x0 = start;
        for _ in 0..8 {
            if let (Some(b), Some(r)) = (self.cert_window_blocks(&x0), self.cert_window_rows(&x0, false)) {
                return Some((x0, b, r));
            }
            x0 = self.relay.dag().get(&x0).and_then(|d| d.selected_parent)?;
        }
        None
    }

    /// ⭐⭐ A-F223 CONFLICTED (lane o1, 2026-12-05; docs/A-F223-CONFLICTED-NOTE-DEEP-AUDIT-20261205.md) — THE FOLD'S VERDICT ON A WINDOW
    /// BLOCK'S OUTPUTS, served beside them by `/canon/window`: the outputs of `outs` that are DEAD — the block `id` is folded here (no
    /// longer held unfolded: `unfolded_blocks` keeps a block only until its record folds) and no held canonical record carries the
    /// output. The rule the fold applies to the same window ([`Self::cert_window_rows`] with `applied`: `!self.output_recorded(o)`),
    /// at one site. Empty for a block still unfolded here (its verdict is not made yet) and off the switch (no canonical record ring
    /// to read). A wallet reads it to stop counting a 0-conf note whose payment lost (Bitcoin Core's CONFLICTED).
    /// PRIVACY: a constant broadcast — every node derives it from public blocks and public records, identical for every caller.
    /// AI RESISTANT: (b) code, display only — the door and the fold judge every spend; a node lying here hides or shows a note only in
    /// its caller's display until a record makes it. SCALE: ≤ the block's outputs × the judged ring (the fold's own lookup); nothing kept.
    #[must_use]
    pub fn window_block_dead_outputs(&self, id: &[u8; 32], outs: &[crate::spend_frontier::Digest4]) -> Vec<crate::spend_frontier::Digest4> {
        if !crate::canon_chain::canon_live() || self.unfolded_blocks.iter().any(|b| b.id().as_bytes() == id) {
            return Vec::new();
        }
        outs.iter().filter(|o| !self.output_recorded(o)).copied().collect()
    }

    /// The blocks of `x`'s unfolded window (see [`Self::cert_window_rows`]) with their published payment outputs, in walk order.
    pub fn cert_window_blocks(&self, x: &crate::block::BlockId) -> Option<Vec<([u8; 32], Vec<crate::spend_frontier::Digest4>)>> {
        let dag = self.relay.dag();
        let top = dag.get(x)?.blue_score;
        let floor = top.saturating_sub(CERT_WINDOW_LEVELS);
        let mut seen: std::collections::BTreeSet<crate::block::BlockId> = std::collections::BTreeSet::new();
        let mut stack: Vec<crate::block::BlockId> = vec![*x];
        let mut out = Vec::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            // ⛔⛔ WINDOW-OF-X0 (2026-11-29; AGENTS.md §2 RELIABLE, NO ASSUMPTIONS): `W(X0)` is a function of X0's PAST ALONE, as this
            // doc states — so a parent this node does not hold yet is NOT skipped (the set would be what this node holds, not X0's
            // past), and a block held only as a SHELL (no body: empty published outputs) is NOT a row (its root would change the
            // moment its body arrives). Either makes the window unbuildable here, now: the serve route picks a block whose window
            // builds, and a spend judged against it waits for the bodies (NOTHING HALTS: the record lane is already asking).
            // MEASURED why (bridge proof on 72c98649, rig n0): every spend wrapper the operator wallet built was refused, its
            // stated R* never this node's, while the wallet fetched X0's rows from this very node seconds earlier — the rows
            // changed between the two reads as bodies and parents arrived (164 late bodies, 176 payload gaps in the run).
            let Some(n) = dag.get(&id) else { return None };
            if n.blue_score < floor {
                continue;
            }
            if out.len() >= usdm_agg::span_chain::EPOCH_FIXED_RECORDS {
                return None;
            }
            let body = match self.unfolded_blocks.iter().find(|b| b.id() == id) {
                Some(b) if !b.pow_proof.is_empty() => b.block().clone(),
                _ => self.block_window.get_whole(&id)?, // a whole body or nothing: never a shell's empty outputs
            };
            out.push((*id.as_bytes(), Self::block_payment_outputs(&body)));
            stack.extend(n.header.parents.iter().copied());
        }
        Some(out)
    }

    /// ⭐ C6 — a block's PUBLISHED payment outputs: every tree-form statement's `c0`, `c1`, in body order (public in the block; the note
    /// carrier's cover slots are not among them).
    /// ⛔⛔ UX-1 OBJECT-OUTPUTS-IN-WINDOW (lane o1, 2026-12-01; docs/UX-A-PLUS-DEEP-AUDIT-20261201.md): and every carried object's
    /// CREDITED notes (A-F125's object items, `Block::solstice_object_items`, already public in the body and already record leaves when
    /// the object wins), after the payments. MEASURED why (Solstice run 13, ce95e02a): a faucet-funded wallet's send waited 45.0 s for
    /// its note to stand — the census read "2 proven list(s), 0 pending in the window, 0 in an open buffer" at every pass — because a
    /// faucet drip is a `Class::BridgeCredit` object (a peg-in is the same object) and the window listed only tree-form payments'
    /// outputs, so every note a deposit, a drip or a reward credits waited for its record to settle before it could be spent. SOUND:
    /// the fold rebuilds this window APPLIED (`cert_window_rows`: an output no held canonical record carries is dead), so a spend from
    /// a refused object's note loses at its fold as one from a lost payment's does. FORMAT (Solstice, unreleased): the rows' roots
    /// change with the set; every node and every wallet read both from this one function. PRIVACY: nothing new is published (the
    /// items' outputs are body fields every node holds). SCALE: the block's object items, ≤ its object count.
    pub fn block_payment_outputs(body: &crate::block::Block) -> Vec<crate::spend_frontier::Digest4> {
        let mut out = Vec::new();
        for raw in &body.tx_bodies {
            let Some(tx) = crate::chain_object::decode_exact::<crate::mempool::PqTx>(raw) else { continue };
            if let Some((_, st)) = crate::spend_evidence::tree_evidence_of(&tx) {
                out.push(st.c0);
                out.push(st.c1);
            }
        }
        for it in &body.solstice_object_items {
            out.extend(it.outputs.iter().filter_map(crate::spend_frontier::cm_bytes_to_root));
        }
        out
    }

    /// ⭐ C10 — was output `o` applied by the fold: does a canonical record this node holds (shard 0's ring or a held shard's) carry it?
    /// The records are the fold's own output (`span_chain::SpanRecord::leaves`, the applied notes), chain state every node derives alike.
    pub fn output_recorded(&self, o: &crate::spend_frontier::Digest4) -> bool {
        std::iter::once(0).chain(self.canon_shards.keys()).any(|j| self.shard_recent(j).is_some_and(|r| r.record_leaves_carrying(o).is_some()))
    }

    /// ⭐⭐ FIN-ASK-HUB — the HUB of `tag`'s lock committee: its first-drawn member (`lock_committee` order: one function of the chain).
    pub fn lock_hub_of(&self, tag: &[u8; 32]) -> Option<[u8; 32]> {
        self.lock_committee_of(tag).first().map(|(id, _)| *id)
    }

    /// ⭐⭐ FIN-ASK-HUB — the onions THIS node, as the hub of `ask`'s committee (`me` its vote id), forwards the ask to: every other
    /// member with an onion. Empty when this node is not that hub. SCALE: ≤ FIN_COMMITTEE_C − 1, over the hub's kept streams.
    pub fn lock_hub_forwards(&self, ask: &crate::spend_lock::LockAsk, me: &[u8; 32]) -> Vec<String> {
        let committee = self.lock_committee_of(&ask.tags[0]);
        if committee.first().map(|(id, _)| id) != Some(me) {
            return Vec::new();
        }
        committee
            .iter()
            .skip(1)
            .filter_map(|(id, _)| self.peer_dir.addr_of_owner(id).and_then(|a| crate::peer_directory::onion_host_of(&a)))
            .collect()
    }

    /// ⭐⭐ FIN-ASK-HUB — take a lock page as the HUB of its statements: each lock through the one lock door (`ingest_spend_lock`),
    /// and every one the door verified (counted, early or already held) kept in [`Node::hub_locks`] for the payers' collects.
    pub fn hub_lock_take(&mut self, body: &[u8]) -> usize {
        let Ok(locks) = postcard::from_bytes::<Vec<SpendLock>>(body) else { return 0 };
        let mut kept = 0usize;
        for l in locks.into_iter().take(crate::spend_lock::CERT_LOCKS_MAX) {
            if matches!(self.ingest_spend_lock(l.clone()), LockOutcome::Refused) {
                continue;
            }
            let Some(voter) = l.voter() else { continue };
            let at = match self.hub_locks.iter().position(|(s, _)| *s == l.statement) {
                Some(i) => i,
                None => {
                    self.hub_locks.push_back((l.statement, Vec::new()));
                    while self.hub_locks.len() > HUB_LOCK_STATEMENTS {
                        self.hub_locks.pop_front();
                    }
                    self.hub_locks.len() - 1
                }
            };
            let row = &mut self.hub_locks[at].1;
            if row.len() < crate::validator::FIN_COMMITTEE_C && !row.iter().any(|x| x.voter() == Some(voter)) {
                row.push(l);
                kept += 1;
            }
        }
        kept
    }

    /// ⭐⭐ FIN-ASK-HUB — the collect serve: `LOCK_COLLECT_TAG ‖ done ‖ postcard(locks)` — the verified locks this node holds on the
    /// collect's statement (its lock book and its early ring, every one through the lock door) from members of its committee whose
    /// stripe is the collect's, and `done` once the committee's locks held reach 2/3 of its weight (`quorum_math::two_thirds_met`,
    /// the certificate's own rule). The transport streams the new ones as they arrive (`arti_transport` collect stream).
    pub fn lock_collect_serve(&self, req: &[u8]) -> Vec<u8> {
        let mut out = crate::spend_lock::LOCK_COLLECT_TAG.to_vec();
        let Some((ask, stripe)) = crate::spend_lock::parse_lock_collect(req) else { return Vec::new() };
        let statement = ask.statement();
        let committee = self.lock_committee_of(&ask.tags[0]);
        let total: u128 = committee.iter().map(|(_, w)| *w).sum();
        let weight = |v: &[u8; 32]| committee.iter().find(|(id, _)| id == v).map(|(_, w)| *w);
        let mut held: std::collections::BTreeMap<[u8; 32], SpendLock> = std::collections::BTreeMap::new();
        if let Some(m) = self.lock_book.get(&statement) {
            for (v, l) in m {
                held.insert(*v, l.clone());
            }
        }
        for (v, l) in &self.lock_early {
            if l.statement == statement {
                held.entry(*v).or_insert_with(|| l.clone());
            }
        }
        for (_, row) in self.hub_locks.iter().filter(|(s, _)| *s == statement) {
            for l in row {
                if let Some(v) = l.voter() {
                    held.entry(v).or_insert_with(|| l.clone());
                }
            }
        }
        let have: u128 = held.keys().filter_map(|v| weight(v)).sum();
        let done = total > 0 && crate::quorum_math::two_thirds_met(have, total);
        let mine: Vec<SpendLock> = held
            .into_iter()
            .filter(|(v, _)| weight(v).is_some() && crate::spend_lock::lock_stripe_of(v) == stripe)
            .map(|(_, l)| l)
            .take(crate::spend_lock::CERT_LOCKS_MAX)
            .collect();
        out.push(u8::from(done));
        out.extend_from_slice(&postcard::to_allocvec(&mine).unwrap_or_default());
        out
    }

    /// ⭐⭐ FIN-ASK-PREP — the onions to keep prepared lock streams to: every member of the current committee of each hinted shard
    /// (the wallet's next spends', `NodeRuntime::lock_prep_shards`) that publishes an onion. SCALE: ≤ 2 × `FIN_COMMITTEE_C`.
    pub fn lock_prep_hosts(&self, shards: &[u32]) -> Vec<String> {
        let Some(tip_blue) = self.selected_tip().and_then(|t| self.dag().get(&t).map(|n| n.blue_score)) else { return Vec::new() };
        let k = self.k_of_epoch(self.canon_index / crate::canon_carrier_core::EPOCH as u64).max(1);
        // ⭐⭐ FIN-ASK-HUB: a payment asks its committee's HUB on HUB_STRIPES prepared streams (one host, listed that many times),
        // never all 64 members: 4 rendezvous a payment, constant in the committee and the nodes
        let mut out: Vec<String> = Vec::new();
        for &s in shards {
            if u64::from(s) >= k {
                continue;
            }
            let Some((hub, _)) = self.lock_committee_of_shard_at(s, tip_blue).into_iter().next() else { continue };
            if let Some(onion) = self.peer_dir.addr_of_owner(&hub).and_then(|a| crate::peer_directory::onion_host_of(&a)) {
                if !out.contains(&onion) {
                    out.extend(std::iter::repeat(onion).take(usize::from(crate::spend_lock::HUB_STRIPES)));
                }
            }
        }
        out
    }

    /// ⭐⭐ FIN-CERT-CARRIED — THE ASSEMBLER: once this node's lock book holds locks of ≥ 2/3 of a payment's lock committee (its
    /// spend tag's shard, this epoch) over one statement, it builds the `LockCertificate` (the payment's tags and outputs from the
    /// pooled payment, every committee lock it holds) and pools it as `Class::LockCert` on the bond lane, once a statement
    /// (`certs_pooled`). The fold verifies it again (`apply` at the bond lane): a certificate this node builds wrongly files nothing.
    /// SCALE: one committee draw and one weight sum a counted lock; at most CERT_LOCKS_MAX locks a certificate.
    pub fn maybe_certify(&mut self, statement: &[u8; 32]) {
        if self.certs_pooled.contains(statement) {
            return;
        }
        // ⭐⭐ LF-2: the payment's tags and outputs from this node's pool, else from the ask this node formed when its wallet asked for
        // the payment's certificate (`watch_payment_of_note`: the payment already laid, so no longer pooled) — one statement either way
        let from_pool = self
            .pool_payment_by_statement(statement)
            .and_then(Self::spend_tuple_of)
            .map(|st| (Self::lock_statement_of_tuple(&st).1, st.out0_cm, st.out1_cm));
        let Some((tags, out0_cm, out1_cm)) = from_pool.or_else(|| {
            self.own_lock_wants.iter().find(|(s, _)| s == statement).map(|(_, a)| (a.tags.to_vec(), a.out0_cm, a.out1_cm))
        }) else {
            return;
        };
        let Some(first) = tags.first() else { return };
        let committee = self.lock_committee_of(first);
        let total: u128 = committee.iter().map(|(_, w)| *w).sum();
        let Some(book) = self.lock_book.get(statement) else { return };
        let locks: Vec<crate::spend_lock::SpendLock> =
            book.iter().filter(|(v, _)| committee.iter().any(|(id, _)| id == *v)).map(|(_, l)| l.clone()).take(crate::spend_lock::CERT_LOCKS_MAX).collect();
        let have: u128 = locks.iter().map(|l| l.voter().and_then(|v| committee.iter().find(|(id, _)| *id == v)).map_or(0, |(_, w)| *w)).sum();
        if total == 0 || !crate::quorum_math::two_thirds_met(have, total) {
            return;
        }
        let Some(expiry) = locks.first().map(|l| l.expiry) else { return };
        let cert = crate::spend_lock::LockCertificate { tags, out0_cm, out1_cm, expiry, locks };
        // ⭐⭐ FIN-CERT-DIRECT D4 (design doc 'DECIDED FIN-CERT-DIRECT'): the certificate is HELD, never published for an honest
        // payment — the fold needs it only against a conflicting spend (D5, `cert_conflict_seen`), so an honest payment lands no
        // certificate byte on any other node (MEASURED why: publishing every one cost ≈ 229 KB a payment on every node, the reach
        // model's P2cert 1/s).
        // ⛔ CANON-LOCK-CLOCK (A-F179, lane o1, 2026-12-01): a certificate formed is named, with its committee's share. MEASURED why: run 17 had no
        // line for an ask or a certificate, so "FINAL not within 300 s" could not say whether locks were never asked or never answered.
        // DIGITAL-CASH-PRIVACY-REVIEWED: counts only; no statement, tag, note, amount or signer.
        eprintln!("[fin-cert] a payment's lock certificate formed here: {} lock(s) of a {}-member committee (expiry epoch {expiry})", cert.locks.len(), committee.len());
        self.certs_pooled.insert(*statement);
        while self.certs_pooled.len() > LOCK_BOOK_MAX {
            self.certs_pooled.pop_first();
        }
        for t in &cert.tags {
            self.cert_tags.insert(*t, *statement);
        }
        self.certs_held.insert(*statement, cert);
        while self.certs_held.len() > LOCK_BOOK_MAX {
            if let Some((_, old)) = self.certs_held.pop_first() {
                for t in &old.tags {
                    self.cert_tags.remove(t);
                }
            }
        }
    }

    /// ⭐⭐ FIN-CERT-DIRECT D5 — A HELD CERTIFICATE IS PUBLISHED THE MOMENT A CONFLICTING SPEND OF ITS TAGS IS SEEN: `tags` spent by a
    /// payment whose statement is not the certified one (a pool arrival, or a payment a grafted block carries). Then, and only
    /// then, it travels as `Class::LockCert` (the fold files it, `certified_ring`, and the window rule makes the uncertified spend
    /// lose). Returns how many it published. Work: one index lookup a tag (`cert_tags`).
    /// What protects it (AI RESISTANT a + a NAMED ASSUMPTION): the certificate is 2/3 of the committee's signatures, checked at the
    /// fold; the assumption is that one honest holder (the payee's node, the payer's, a member) sees the conflict and publishes
    /// within the fold window Δ — past it the conflict folds first-wins as today (the cash layer never waits on it).
    pub fn cert_conflict_seen(&mut self, tags: &[[u8; 32]], statement: &[u8; 32]) -> usize {
        let hits: Vec<[u8; 32]> = tags.iter().filter_map(|t| self.cert_tags.get(t).copied()).filter(|s| s != statement).collect();
        let mut published = 0;
        for s in hits {
            let Some(cert) = self.certs_held.remove(&s) else { continue };
            for t in &cert.tags {
                self.cert_tags.remove(t);
            }
            let blob = crate::chain_object::frame(crate::chain_object::Class::LockCert, &cert.to_wire());
            if matches!(self.publish_valueless_asset_object(blob, "lock-cert"), crate::node::AssetSpendOutcome::Published) {
                published += 1;
                // DIGITAL-CASH-PRIVACY-REVIEWED: a count only (no tag, statement or key).
                eprintln!("[fin-cert] a conflicting spend of a certified payment's tags was seen: its certificate is published (1)");
            }
        }
        published
    }

    /// ⭐⭐ FIN-CERT-DIRECT D2 — serve a lock ask: the locks this node holds on the named statement (its own, as a committee member),
    /// at most `CERT_LOCKS_MAX`; the tag alone when it holds none. Public: a lock is a signature over a statement anyone can read.
    #[must_use]
    pub fn lock_ask_serve(&self, req: &[u8]) -> Vec<u8> {
        self.lock_ask_reply(req, None)
    }

    // A verified reply can arrive before the payment. Use the same bounded waiting
    // ring as the hub, without moving a lock into the counted book. The recipient
    // still checks each reply against its own payment through lock_page_take.
    fn lock_ask_reply(&self, req: &[u8], only: Option<&[u8; 32]>) -> Vec<u8> {
        let mut out = crate::spend_lock::LOCK_PAGE_TAG.to_vec();
        let Some(ask) = crate::spend_lock::parse_lock_ask(req) else { return out };
        let statement = ask.statement();
        let now = self.lock_fold_step();
        let mut voters = std::collections::BTreeSet::new();
        let book = self.lock_book.get(&statement).into_iter().flat_map(|m| m.iter());
        let early = self.lock_early.iter().filter(|(_, l)| l.statement == statement && l.expiry == ask.expiry && l.expiry > now);
        let kept = self.own_locks_kept.iter().filter(|l| l.statement == statement);
        let locks: Vec<SpendLock> = book.map(|(v, l)| (*v, l))
            .chain(kept.filter_map(|l| Some((l.voter()?, l))))
            .chain(early.map(|(v, l)| (*v, l)))
            .filter(|(v, _)| only.is_none_or(|id| id == v) && voters.insert(*v))
            .take(if only.is_some() { 1 } else { crate::spend_lock::CERT_LOCKS_MAX })
            .map(|(_, l)| l.clone())
            .collect();
        if !locks.is_empty() {
            if let Ok(b) = postcard::to_allocvec(&locks) {
                out.extend_from_slice(&b);
            }
        }
        out
    }

    /// ⭐⭐ LF-6 — serve an own-lock ask (kind 46, asked over our own network): THIS node's own lock on the named statement only (its
    /// voter id is `me`), so the page fits one reply block; the tag alone when it holds none. Public, as [`Self::lock_ask_serve`].
    #[must_use]
    pub fn lock_ask_serve_own(&self, req: &[u8], me: &[u8; 32]) -> Vec<u8> {
        self.lock_ask_reply(req, Some(me))
    }

    /// ⭐⭐ FIN-CERT-DIRECT D2 — take a lock answer (after its tag): each lock through the one lock door (`ingest_spend_lock`, which
    /// verifies it and assembles the certificate once 2/3 of the committee's weight is held). Returns the locks it counted.
    pub fn lock_page_take(&mut self, body: &[u8]) -> usize {
        let Ok(locks) = postcard::from_bytes::<Vec<SpendLock>>(body) else { return 0 };
        locks.into_iter().take(crate::spend_lock::CERT_LOCKS_MAX).filter(|l| matches!(self.ingest_spend_lock(l.clone()), LockOutcome::Counted)).count()
    }

    /// ⭐⭐ FIN-CERT-DIRECT D2 — note a payment THIS node's own wallet sent (its statement and its spend tag), the only payments it
    /// asks locks for (every node asking for every payment would be the gossip cost again). Bounded by `LOCK_BOOK_MAX`.
    pub fn note_own_payment(&mut self, tx: &PqTx) {
        let Some(st) = Self::spend_tuple_of(tx) else { return };
        let Some(expiry) = self.lock_expiry_of(tx) else {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed phrase. (A-F179: under the constant chain this fired for every payment before the fix.)
            eprintln!("[fin-ask] ⛔ an own payment states no lock expiry: no lock is asked for it");
            return;
        };
        // DIGITAL-CASH-PRIVACY-REVIEWED: the public epoch number only.
        eprintln!("[fin-ask] an own payment wants locks (expiry epoch {expiry}, lock clock {})", self.lock_fold_step());
        let ask = crate::spend_lock::LockAsk { tags: [st.nullifier, st.tag1], out0_cm: st.out0_cm, out1_cm: st.out1_cm, expiry };
        let statement = ask.statement();
        // ⭐⭐ LF-2: the payer's own outputs (its change, the payee's note) are watched too, so its wallet reads them FINAL by certificate
        for cm in Self::tx_output_cms(tx) {
            self.note_watched(cm, statement);
        }
        self.want_locks(statement, ask);
    }

    /// One payment this node asks its committee's locks for. Bounded by `LOCK_BOOK_MAX` (the oldest want leaves first).
    ///
    /// ⛔⛔ LF-2-OWN-LOCK (lane o1, 2026-12-02; run 37's fin-lock RED, 1baeba686): a node that is ITSELF a member of the payment's
    /// committee signed its lock while the payment was pooled; once the payment was laid that lock left the book for `own_locks_kept`
    /// (`lock_book_tick`). When its wallet later watched the payment, the want came back, but `maybe_certify` counts only the BOOK and
    /// the ask schedule never asks this node itself (it files no address for its own seat), so the payee held 1 of a 2-member
    /// committee's locks for ever ("0 member ask(s) due, 0 left", 545 s). Its own kept lock on the statement returns to the book here,
    /// where every lock it holds for a wanted statement is counted, and the assembler runs at once (the other members' locks may already
    /// be held). SCALE: one walk of `own_locks_kept` (≤ OWN_LOCKS_KEPT_MAX) a want; the book's ceiling (LOCK_BOOK_MAX) holds.
    fn want_locks(&mut self, statement: [u8; 32], ask: crate::spend_lock::LockAsk) {
        self.own_lock_wants.retain(|(s, _)| *s != statement);
        self.own_lock_wants.push_back((statement, ask));
        while self.own_lock_wants.len() > LOCK_BOOK_MAX {
            self.own_lock_wants.pop_front();
        }
        let own: Vec<SpendLock> = self.own_locks_kept.iter().filter(|l| l.statement == statement).cloned().collect();
        let mut back = false;
        for l in own {
            let Some(voter) = l.voter() else { continue };
            if self.lock_book.len() < LOCK_BOOK_MAX || self.lock_book.contains_key(&statement) {
                self.lock_book.entry(statement).or_default().insert(voter, l);
                back = true;
            }
        }
        if back {
            self.maybe_certify(&statement);
        }
    }

    fn note_watched(&mut self, cm: [u8; 32], statement: [u8; 32]) {
        if !self.watched_notes.contains_key(&cm) {
            while self.watched_notes.len() >= LOCK_BOOK_MAX {
                self.watched_notes.pop_first();
            }
        }
        self.watched_notes.insert(cm, statement);
    }

    /// ⭐⭐ LF-2 (lane o1, 2026-12-02; docs/LOCK-FINAL-DEEP-AUDIT-20261202.md LF-2) — FINAL BY CERTIFICATE FOR THE NOTES THIS NODE'S OWN
    /// WALLET HOLDS. For each note commitment `cm` the wallet names: the payment that MADE it (this node's pool, else a block it holds
    /// unfolded, `tx_bodies`) is watched — its lock ask formed from the payment itself (`spend_tuple_of`, `lock_expiry_of`, as the payer's
    /// node forms it) and asked of its committee by the same machinery as the payer's own sends (`own_lock_wants`; over Tor by onion,
    /// over our own network by hidden service, LF-6) — and the answer is whether a lock certificate (2/3 of the committee's weight, every
    /// lock verified at this node's lock door) is held for it. `true` = FINAL now; `false` = not yet (the wallet keeps depth finality as
    /// the backstop: a payment whose epoch passed before its locks were gathered is FINAL at work depth, never "pending" for ever).
    /// PRIVACY: called only by the wallet on ITS OWN co-located node (the wallet refuses to send it to a remote node), so which note it
    /// asks about never leaves the device; the asks to the committee are the payer's own shape (a fresh circuit or a sealed hidden-service
    /// ask a member, one statement each). AI RESISTANT (a): the certificate counts only signatures that verify under bonded keys at
    /// this node's own door; a lying member or relay gains nothing. SCALE: one decode of the held window's payment bodies a call that
    /// names an unwatched note (bounded by the window and the names given, `FINAL_ASK_MAX`); a watched note is one map read.
    pub fn final_by_certificate(&mut self, cms: &[[u8; 32]]) -> Vec<bool> {
        let cms = &cms[..cms.len().min(FINAL_ASK_MAX)];
        let unwatched: Vec<[u8; 32]> = cms.iter().filter(|cm| !self.watched_notes.contains_key(*cm)).copied().collect();
        if !unwatched.is_empty() {
            // the payment of each unwatched note: the pool first, then the held window's bodies (decoded once for this call)
            let mut found: Vec<([u8; 32], PqTx)> = Vec::new();
            for tx in self.mempool().iter() {
                for cm in Self::tx_output_cms(tx) {
                    if unwatched.contains(&cm) {
                        found.push((cm, tx.clone()));
                    }
                }
            }
            if found.len() < unwatched.len() {
                for raw in self.unfolded_blocks.iter().flat_map(|b| b.tx_bodies.iter()) {
                    let Some(tx) = crate::chain_object::decode_exact::<PqTx>(raw) else { continue };
                    for cm in Self::tx_output_cms(&tx) {
                        if unwatched.contains(&cm) && !found.iter().any(|(c, _)| *c == cm) {
                            found.push((cm, tx.clone()));
                        }
                    }
                }
            }
            let now = self.lock_fold_step();
            for (cm, tx) in found {
                let (Some(st), Some(expiry)) = (Self::spend_tuple_of(&tx), self.lock_expiry_of(&tx)) else { continue };
                if expiry <= now {
                    continue; // its locks expired with its epoch: FINAL comes from depth
                }
                let ask = crate::spend_lock::LockAsk { tags: [st.nullifier, st.tag1], out0_cm: st.out0_cm, out1_cm: st.out1_cm, expiry };
                let statement = ask.statement();
                self.note_watched(cm, statement);
                if !self.certs_pooled.contains(&statement) {
                    self.want_locks(statement, ask);
                }
            }
        }
        cms.iter()
            .map(|cm| self.watched_notes.get(cm).is_some_and(|s| self.certs_pooled.contains(s) || self.certs_held.contains_key(s)))
            .collect()
    }

    /// ⭐⭐ FIN-CERT-DIRECT D2 — the lock asks due now: for each own payment with no certificate yet, each member of its lock committee
    /// whose lock this node does not hold, at the member's onion (from the peer directory: the node key IS the vote key, DB-341).
    /// At most `asks` asks (the tick's bound). A payment whose certificate is held leaves the list.
    pub fn lock_asks_due(&mut self, asks: usize) -> Vec<(String, Vec<u8>)> {
        self.lock_asks_due_except(asks, &|_| false)
    }

    /// ⭐⭐ FIN-ASK-HUB — the payments this node still wants locks for, each with its committee's hub onion (`None` when the hub
    /// publishes none, or is this node): the runtime asks the hub first and falls back to [`Self::lock_asks_due_except`].
    pub fn lock_wants_with_hub(&mut self) -> Vec<([u8; 32], crate::spend_lock::LockAsk, Option<String>)> {
        self.own_lock_wants.retain(|(s, _)| !self.certs_held.contains_key(s) && !self.certs_pooled.contains(s));
        self.own_lock_wants
            .iter()
            .map(|(s, a)| {
                let hub = self.lock_hub_of(&a.tags[0]).and_then(|h| self.peer_dir.addr_of_owner(&h)).and_then(|x| crate::peer_directory::onion_host_of(&x));
                (*s, a.clone(), hub)
            })
            .collect()
    }

    /// ⛔ LOCK-ASK-REACH (lane o1, 2026-12-01; run 26's fin-lock red) — for `tag`'s lock committee now: its size, how many of its members
    /// the peer directory can address (this node never files itself, so its own seat counts as unaddressed), and the directory's size.
    /// Counts only, for the runtime's `[lock-tick] asks:` line. MEASURED why: run 26's payer printed `0 with a hub onion known … 0 member
    /// ask(s) due` for 25 minutes while its peer was ready to sign, and its log could not say whether the committee was empty or its
    /// members unaddressed. SCALE: one committee (≤ FIN_COMMITTEE_C lookups) a call, at most once a lock tick.
    #[must_use]
    pub fn lock_ask_reach(&self, tag: &[u8; 32]) -> (usize, usize, usize) {
        let committee = self.lock_committee_of(tag);
        let probe = crate::spend_lock::LockAsk { tags: [[0u8; 32]; 2], out0_cm: [0u8; 32], out1_cm: [0u8; 32], expiry: 0 };
        // LF-6: a member is addressed when either network can reach it (its onion or its hidden service), as the asks resolve it
        let addressed = committee.iter().filter(|(id, _)| self.lock_member_target(id, &probe).is_some()).count();
        (committee.len(), addressed, self.peer_dir.len())
    }

    /// ⛔ LOCK-ASK-IDS (lane o1, 2026-12-02): run 27's fin-lock ended with `committee 2 member(s), 0 addressed, directory 1 peer(s)` on
    /// the payer, and reading the code refuted a key mismatch (one key signs the record and holds the seat, DB-341). The first four
    /// bytes of each committee member's id and of each directory owner's id, so one tick names the id that does not resolve.
    /// DIGITAL-CASH-PRIVACY-REVIEWED: public ids only (the chain's validator roster and the gossiped peer records), four bytes each.
    pub fn lock_ask_ids(&self, tag: &[u8; 32]) -> (Vec<String>, Vec<String>) {
        let short = |id: &[u8; 32]| id[..4].iter().map(|b| format!("{b:02x}")).collect::<String>();
        (self.lock_committee_of(tag).iter().map(|(id, _)| short(id)).collect(), self.peer_dir.owner_ids().map(short).collect())
    }

    /// [`Self::lock_asks_due`] for the payments `skip` does not name (a payment whose hub ask is still inside its window).
    pub fn lock_asks_due_except(&mut self, asks: usize, skip: &dyn Fn(&[u8; 32]) -> bool) -> Vec<(String, Vec<u8>)> {
        self.own_lock_wants.retain(|(s, _)| !self.certs_held.contains_key(s) && !self.certs_pooled.contains(s));
        let mut out = Vec::new();
        for (statement, ask) in self.own_lock_wants.iter().filter(|(s, _)| !skip(s)) {
            let held = self.lock_book.get(statement);
            for (id, _) in self.lock_committee_of(&ask.tags[0]) {
                if out.len() >= asks {
                    return out;
                }
                if held.is_some_and(|m| m.contains_key(&id)) {
                    continue;
                }
                let Some(target) = self.lock_member_target(&id, ask) else { continue };
                out.push(target);
            }
        }
        out
    }

    /// ⭐⭐ LF-6 — where a lock ask to member `id` goes, and in what form: on OUR network (`pqmix::aimed_on_own`: the person chose it,
    /// or Tor is down) its signed hidden service (`mix:<address>`, the own-lock ask, whose answer fits one reply block); otherwise its
    /// onion (the kind-40 ask). Each falls to the other when the member published only one. `None` when it published neither.
    fn lock_member_target(&self, id: &[u8; 32], ask: &crate::spend_lock::LockAsk) -> Option<(String, Vec<u8>)> {
        let onion = || self.peer_dir.addr_of_owner(id).and_then(|a| crate::peer_directory::onion_host_of(&a)).map(|o| (o, crate::spend_lock::lock_ask(ask)));
        let mix = || self.peer_dir.mix_of_owner(id).map(|m| (m, crate::spend_lock::lock_ask_own(ask)));
        if crate::pqmix::aimed_on_own() {
            mix().or_else(onion)
        } else {
            onion().or_else(mix)
        }
    }

    /// FIN-CERT-DIRECT D4 — the certificate this node holds for `statement`, for the payee's readout.
    pub fn held_certificate(&self, statement: &[u8; 32]) -> Option<&crate::spend_lock::LockCertificate> {
        self.certs_held.get(statement)
    }

    pub fn lock_signer_has_weight(&self, voter: &[u8; 32]) -> bool {
        self.validators.finality_weight_of_at(voter, self.fold_cursor_blue()) > 0
    }

    /// Does a block this node holds above its fold already SPEND `tag`? The pool's own reader of that fact
    /// (`spent_by_an_unfolded_block`, DB-353/DB-367): a tag counts only when the block JUSTIFIES it, so a producer that
    /// merely names a victim's pending tag in its fill stops no validator from locking the victim's payment, and only a
    /// block on the chain this node follows counts.
    pub fn tag_in_held_blocks(&self, tag: &[u8; 32]) -> bool {
        self.spent_by_an_unfolded_block(tag)
    }

    /// ⭐ THE PAYMENTS THIS VALIDATOR MAY LOCK NOW (§11.2 "Lock", rules 1–3; rule 4, the write-ahead, is the caller's).
    /// A payment qualifies when: it is in this node's own pool (so it passed this node's own pool door: its proofs, its
    /// anchor in this node's ring, its fee and stamp); it is a note spend; its anchor has at least HALF the ring left
    /// (so a locked payment has that long to enter a final block); and none of its tags appears in a block this node
    /// holds above its fold (a tag a held block already spends is not this validator's to promise).
    /// `skip(candidate)` is the caller's own table: a payment it already locked, or one whose tag it locked to
    /// another statement. It sees the whole candidate, lifetime included, and a skipped payment never takes one of
    /// the `cap` places. At most `cap` candidates: the tick's work bound; the next tick takes the next ones.
    /// DERIVED: "half the ring" is the one margin — a lock signed with less could outlive its own payment.
    /// cons: one ring lookup per pool payment per call (at most one ring of 40-byte entries compared), before `skip`.
    pub fn lockable_payments(&self, skip: &dyn Fn(&LockCandidate) -> bool, cap: usize) -> Vec<LockCandidate> {
        let now = self.lock_fold_step();
        let mut out = Vec::new();
        for tx in self.mempool().iter() {
            if out.len() >= cap {
                break;
            }
            let Some(st) = Self::spend_tuple_of(tx) else { continue };
            let (statement, tags) = Self::lock_statement_of_tuple(&st);
            let Some(expiry) = self.lock_expiry_of(tx) else { continue };
            let cand = LockCandidate { statement, tags, expiry, outs: [st.out0_cm, st.out1_cm] };
            if skip(&cand) {
                continue;
            }
            // ⛔ CANON-LOCK-CLOCK: under the switch the payment's stated epoch is the open one (the ask door's rule); before it, half the
            // ring left (unchanged)
            let lockable = if crate::canon_chain::canon_live() {
                self.lock_expiry_signable(expiry, now)
            } else {
                expiry.saturating_sub(now) >= (self.anchor_ring_len() as u64) / 2
            };
            if !lockable {
                continue;
            }
            if cand.tags.iter().any(|t| self.tag_in_held_blocks(t)) {
                continue;
            }
            out.push(cand);
        }
        out
    }

    /// Does this node hold `voter`'s lock on `statement`, counted or waiting?
    pub fn holds_lock_from(&self, statement: &[u8; 32], voter: &[u8; 32]) -> bool {
        self.lock_book.get(statement).is_some_and(|m| m.contains_key(voter))
            || self.lock_early.iter().any(|(v, l)| v == voter && l.statement == *statement)
    }

    /// ⭐ THE LOCKS VALIDATOR `me` SHOULD SIGN NOW ([`Self::lockable_payments`] under its own table `guard`):
    /// a payment its table admits and it has not signed; and a payment it DID sign whose lock this node no longer
    /// holds. The second case is a restart: the node's book is memory and starts empty, while the table and the pool
    /// payment are still here, so without it a restarted validator's lock on every payment in flight is gone for good
    /// (nobody re-sends a lock). It is signed again only under the expiry the table recorded, so the validator states
    /// one lifetime per statement; a peer that still holds the first copy reads the second as a duplicate.
    /// Never listed: a payment any of whose tags the table binds to another statement (the double spend's other side).
    /// cons: after a restart, one signature and one two-cell message per payment still in the pool, once.
    pub fn lock_work_for(&self, me: &[u8; 32], guard: &crate::spend_lock::LockGuard, cap: usize) -> Vec<LockCandidate> {
        self.lockable_payments(
            &|c| {
                // ⭐⭐ FIN-LOCK-MERGE (design §9.25b): only the epoch's lock committee of the payment's spend-tag shard locks it —
                // a fixed-size committee, never the whole bonded set (SAFE AT SCALE)
                if !c.tags.first().is_some_and(|t| self.lock_committee_holds(me, t)) {
                    return true;
                }
                if !guard.admits(&c.tags, &c.statement) {
                    return true; // a tag of it is this key's promise to another statement
                }
                if !guard.holds(&c.tags, &c.statement) {
                    return false; // new to this key
                }
                // signed before: again only when this node lost the lock, and only under the lifetime first stated
                self.holds_lock_from(&c.statement, me) || guard.held_expiry(&c.tags, &c.statement) != Some(c.expiry)
            },
            cap,
        )
    }

    /// ⭐⭐ FIN-STAGE S3 — the one payment named by `statement`, when THIS key may lock it now: the same rules as the tick's
    /// (`lock_work_for`: the committee, the write-ahead table, the pool's own lockable rules), for exactly that statement.
    /// ⭐⭐ FIN-PROMISE P1 — the candidate a lock ask states, when THIS key may promise it now WITHOUT the payment: the epoch's
    /// committee holds the key for the spend tag's shard; the write-ahead table admits the statement (no tag promised to another);
    /// no held block above the fold spends a tag; the expiry lies inside the anchor ring's window (`[now + ring/2, now + ring]`, the
    /// pool's own margin, so a promise never outlives its payment's anchor). A key that promised it before signs again only under
    /// the expiry it first stated. Validity is not judged here: the payee judges it, and the fold counts the certificate only with
    /// its payment carried (FIN-PROMISE-FOLD), so a promise over an invalid statement voids itself.
    pub fn lock_work_for_ask(&self, me: &[u8; 32], guard: &crate::spend_lock::LockGuard, ask: &crate::spend_lock::LockAsk) -> Option<LockCandidate> {
        let c = LockCandidate { statement: ask.statement(), tags: ask.tags.to_vec(), expiry: ask.expiry, outs: [ask.out0_cm, ask.out1_cm] };
        let now = self.lock_fold_step();
        // ⛔ CANON-LOCK-CLOCK: the ring window before the switch, the open epoch under it (`lock_expiry_signable`)
        if !self.lock_expiry_signable(c.expiry, now) {
            return None;
        }
        if !self.lock_committee_holds(me, &c.tags[0]) || !guard.admits(&c.tags, &c.statement) {
            return None;
        }
        if c.tags.iter().any(|t| self.tag_in_held_blocks(t)) {
            return None;
        }
        if guard.holds(&c.tags, &c.statement) && !self.holds_lock_from(&c.statement, me) && guard.held_expiry(&c.tags, &c.statement) == Some(c.expiry) {
            return None; // already promised and held: the answer serves it
        }
        if guard.holds(&c.tags, &c.statement) && guard.held_expiry(&c.tags, &c.statement) != Some(c.expiry) {
            return None; // one statement, one expiry
        }
        Some(c)
    }

    /// The pool payment whose statement is `statement`, if this node holds one.
    /// cons: one pass over the pool (a digest of at most 320 B per payment); the pool is bounded by its own cap.
    fn pool_payment_by_statement(&self, statement: &[u8; 32]) -> Option<&PqTx> {
        self.mempool().iter().find(|tx| Self::lock_statement_of(tx).is_some_and(|(s, _)| s == *statement))
    }

    /// ⭐ THE LOCK DOOR — every lock this node counts enters here (its own, from `lock_tick`; a peer's, from gossip).
    /// §9.6: (1) PoW: none, a lock is a signature by a bonded key and the bond is its cost. (2) Its own proof: the
    /// ML-DSA-65 signature under this node's pinned verifier over `lock_msg(network, statement, expiry)`, by a key
    /// that weighs on finality at the height this node judges. (3) Value: a lock creates and moves none, and no fold,
    /// block door or pool rule reads the book (stage 1), so the worst a wrong lock can do is a wrong count on this
    /// node's own wallet page — and a count needs a bonded key's real signature. (4) Replay: refused by the SET, keyed
    /// (statement, validator); a lock from another network fails its signature (the network is in the message); a
    /// lock whose expiry has passed is refused. (5) Work: the length, expiry and duplicate refusals cost nothing and
    /// run first; then ONE signature verify; the book holds at most `LOCK_BOOK_MAX` statements of this node's own
    /// pool, the early ring `LOCK_EARLY_MAX` locks, and a full ring evicts from the validator that holds the most of it
    /// (`lock_early_keep`). (6) Parity with the door it parallels, the vote gossip door
    /// (`ingest_finality_vote_gossip`): the same verifier, the same weight rule, the same duplicate rule. That door
    /// also binds a vote to a block this node holds; a lock binds to a pool payment instead: a lock is COUNTED only
    /// when this node holds the payment and the lock's expiry is exactly that payment's.
    /// ⛔ A LOCK THIS NODE CANNOT JUDGE YET WAITS, IT IS NOT REFUSED. A lock's expiry is its payment's anchor step
    /// plus one ring, on the SIGNER's fold. A receiver whose fold is one step behind the signer reads that expiry as
    /// "more than one ring ahead"; the door refused it on that reading, the signer never re-sends, and the payee's
    /// node stayed at one validator's stake (two real nodes, 2026-11-10 05:20 and 05:33: 50 % of stake at 7.7 s,
    /// never two-thirds). No upper bound is read here: a lock counts only by equality with a held payment's own
    /// lifetime, so a lock that states an absurd one waits in its signer's share of the early ring and counts for
    /// nothing.
    /// CACHE-ONLY: this node's own count of signatures it verified; nothing consensus-visible is decided from it.
    pub fn ingest_spend_lock(&mut self, lock: SpendLock) -> LockOutcome {
        // RL3: an ML-DSA lock is a key and a signature of their widths; a round lock is a 32-byte voter id, no signature, and a round
        // proof whose vote and path are their protocol's sizes (checked again, exactly, by its verify)
        let shape_ok = match &lock.round {
            None => !lock.pubkey.is_empty() && lock.pubkey.len() <= LOCK_PUBKEY_MAX && !lock.sig.is_empty() && lock.sig.len() <= LOCK_SIG_MAX,
            Some(r) => {
                lock.pubkey.len() == 32
                    && lock.sig.is_empty()
                    && r.lock.path.len() <= usdm_decider::vote_sig::ROUND_MAX_DEPTH
                    && r.lock.vote.hashes.len() == usdm_decider::vote_sig::DIMENSION
                    && r.lock.vote.path.len() <= usdm_decider::vote_sig::MAX_DEPTH
                    && lock.to_wire().len() <= crate::spend_lock::ROUND_LOCK_WIRE_MAX
            }
        };
        if !shape_ok {
            return self.lock_door_note(DoorTally::RefusedShape, LockOutcome::Refused);
        }
        if lock.expiry <= self.lock_fold_step() {
            return self.lock_door_note(DoorTally::RefusedExpired, LockOutcome::Refused);
        }
        let Some(voter) = lock.voter() else { return self.lock_door_note(DoorTally::RefusedShape, LockOutcome::Refused) };
        if self.lock_book.get(&lock.statement).is_some_and(|m| m.contains_key(&voter))
            || self.lock_early.iter().any(|(v, l)| *v == voter && l.statement == lock.statement)
        {
            return self.lock_door_note(DoorTally::Duplicate, LockOutcome::Duplicate);
        }
        if !self.lock_signer_has_weight(&voter) {
            return self.lock_door_note(DoorTally::RefusedNoStake, LockOutcome::Refused);
        }
        // ⭐⭐ LF-2: a payment this node WANTS locks for (its wallet's own send, or a received payment its wallet asked to watch) counts
        // like a pooled one, by the expiry its ask states — the payment may already be laid and out of the pool
        let held = self.pool_payment_by_statement(&lock.statement).map(|tx| self.lock_expiry_of(tx)).or_else(|| {
            self.own_lock_wants.iter().find(|(s, _)| *s == lock.statement).map(|(_, a)| Some(a.expiry))
        });
        if let Some(Some(exp)) = held {
            if exp != lock.expiry {
                // a lock that states another lifetime than the payment it names
                return self.lock_door_note(DoorTally::RefusedLifetime, LockOutcome::Refused);
            }
        }
        let genesis = self.params().genesis_parity_commit.clone();
        if !lock.verifies(&genesis, self.finality_verifier.as_ref(), &|v| self.validators.vote_key_of(v)) {
            return self.lock_door_note(DoorTally::RefusedSignature, LockOutcome::Refused);
        }
        match held {
            Some(Some(_)) if self.lock_book.len() < LOCK_BOOK_MAX || self.lock_book.contains_key(&lock.statement) => {
                let statement = lock.statement;
                self.lock_book.entry(statement).or_default().insert(voter, lock);
                self.maybe_certify(&statement);
                self.lock_door_note(DoorTally::Counted, LockOutcome::Counted)
            }
            _ => {
                // the payment is not here yet, or its anchor is not in this node's ring yet: keep the verified lock
                self.lock_early_keep(voter, lock);
                self.lock_door_note(DoorTally::Early, LockOutcome::Early)
            }
        }
    }

    /// One more of `kind` on the door's tally; hands `out` back so a door arm reads as one line.
    fn lock_door_note(&mut self, kind: DoorTally, out: LockOutcome) -> LockOutcome {
        let row = &mut self.lock_door_tally[kind as usize];
        *row = row.saturating_add(1);
        out
    }

    /// What the lock door and the book's tick did, by kind, since this process started (the order of [`DoorTally`]).
    /// CACHE-ONLY: a readout of this process's own door for its operator; no rule reads it.
    #[must_use]
    pub fn lock_door_tally(&self) -> [u64; LOCK_DOOR_KINDS] {
        self.lock_door_tally
    }

    /// Keep a verified lock in the early ring. A full ring evicts the OLDEST lock of the validator holding the MOST
    /// entries: a bonded key that floods the ring (made-up statements, absurd lifetimes) displaces only its own locks,
    /// and every other validator's early locks stay until their payments arrive.
    /// cons: one pass over at most `LOCK_EARLY_MAX` + 1 entries of 32-byte ids per eviction; no hashing.
    fn lock_early_keep(&mut self, voter: [u8; 32], lock: SpendLock) {
        self.lock_early.push_back((voter, lock));
        while self.lock_early.len() > LOCK_EARLY_MAX {
            // O1-FOOTPRINT-REVIEWED: one entry per validator present in the ring, built and dropped inside this call.
            let mut held: std::collections::BTreeMap<[u8; 32], usize> = std::collections::BTreeMap::new();
            for (v, _) in &self.lock_early {
                *held.entry(*v).or_default() += 1;
            }
            let Some(most) = held.into_iter().max_by_key(|(_, n)| *n).map(|(v, _)| v) else { break };
            let Some(at) = self.lock_early.iter().position(|(v, _)| *v == most) else { break };
            self.lock_early.remove(at);
            self.lock_door_tally[DoorTally::GaveWay as usize] = self.lock_door_tally[DoorTally::GaveWay as usize].saturating_add(1);
        }
    }

    /// The book's housekeeping, once per runtime tick: early locks whose payment has arrived are counted (their expiry
    /// checked against the payment now that it is held), and the book is cut back to the payments this node's pool
    /// holds and to locks that have not expired.
    pub fn lock_book_tick(&mut self, me: Option<[u8; 32]>) {
        if self.lock_book.is_empty() && self.lock_early.is_empty() {
            return;
        }
        let now = self.lock_fold_step();
        // O1-FOOTPRINT-REVIEWED: one entry per pool payment, built and dropped inside this call.
        let mut pool: std::collections::BTreeMap<[u8; 32], Option<u64>> = self
            .mempool()
            .iter()
            .filter_map(|tx| Self::lock_statement_of(tx).map(|(s, _)| (s, self.lock_expiry_of(tx))))
            .collect();
        // ⭐⭐ LF-2: a payment this node still WANTS locks for (its wallet's send, or a watched receipt) is held like a pooled one, by its
        // ask's expiry — it may already be laid. O1-FOOTPRINT-REVIEWED: at most LOCK_BOOK_MAX wants, a constant.
        for (s, a) in &self.own_lock_wants {
            pool.entry(*s).or_insert(Some(a.expiry));
        }
        // ⭐⭐ LF-2 — A MEMBER KEEPS ITS OWN LOCK UNTIL IT EXPIRES, apart from the book: when a statement leaves the book (its payment left
        // this node's pool), this node's own unexpired lock on it moves to `own_locks_kept`, so a payee that asks after the payment was laid
        // still gets it (`lock_ask_serve`). Kept apart so the book's capacity stays the pool's (a full ring drops its oldest, never a pool
        // payment's place). SCALE: at most OWN_LOCKS_KEPT_MAX locks of ≈ 5.3 KB (≈ 5.4 MB), f(fixed constants).
        let mut kept: Vec<SpendLock> = Vec::new();
        self.lock_book.retain(|st, m| {
            m.retain(|_, l| l.expiry > now);
            let keep = !m.is_empty() && pool.contains_key(st);
            if !keep {
                if let Some(own) = me.and_then(|me| m.get(&me)) {
                    kept.push(own.clone());
                }
            }
            keep
        });
        self.own_locks_kept.retain(|l| l.expiry > now);
        for l in kept {
            if self.own_locks_kept.len() >= OWN_LOCKS_KEPT_MAX {
                self.own_locks_kept.pop_front();
            }
            self.own_locks_kept.push_back(l);
        }
        // At most one assembly attempt per changed statement per tick.
        let mut promoted = std::collections::BTreeSet::new();
        let early = std::mem::take(&mut self.lock_early);
        for (voter, l) in early {
            if l.expiry <= now {
                continue;
            }
            match pool.get(&l.statement) {
                Some(Some(exp)) if *exp == l.expiry => {
                    if self.lock_book.len() < LOCK_BOOK_MAX || self.lock_book.contains_key(&l.statement) {
                        promoted.insert(l.statement);
                        self.lock_book.entry(l.statement).or_default().insert(voter, l);
                        let _ = self.lock_door_note(DoorTally::CountedFromEarly, LockOutcome::Counted);
                    } else {
                        self.lock_early.push_back((voter, l)); // the book is at its ceiling: the verified lock keeps waiting
                    }
                }
                Some(Some(_)) => {
                    // the payment is here and the lock states another lifetime: dropped, counted for nothing
                    let _ = self.lock_door_note(DoorTally::DroppedLifetime, LockOutcome::Refused);
                }
                _ => self.lock_early.push_back((voter, l)), // still waiting: the order and each validator's share are kept
            }
        }
        for statement in promoted {
            self.maybe_certify(&statement);
        }
    }

    /// How much finality stake has locked `statement`, in basis points of the stake this node judges now (0..=10,000).
    /// CACHE-ONLY: a readout for this node's own wallet page; no rule reads it.
    #[must_use]
    pub fn lock_weight_bp(&self, statement: &[u8; 32]) -> u32 {
        // ⭐⭐ FIN-CERT (design §9.25b): counted over the payment's lock COMMITTEE (its spend tag's shard, this epoch) — the only
        // signers lock_tick asks — when this node holds the payment; over the epoch's whole roster otherwise
        let committee = self
            .pool_payment_by_statement(statement)
            .and_then(Self::lock_statement_of)
            .and_then(|(_, tags)| tags.first().map(|t| self.lock_committee_of(t)))
            .filter(|c| !c.is_empty());
        let h = self.fold_cursor_blue();
        let weigh = |v: &[u8; 32]| match &committee {
            Some(c) => c.iter().find(|(id, _)| id == v).map_or(0, |(_, w)| *w),
            None => self.validators.finality_weight_of_at(v, h),
        };
        let total = committee.as_ref().map_or_else(|| self.validators.total_finality_weight_at(h), |c| c.iter().map(|(_, w)| *w).sum());
        if total == 0 {
            return 0;
        }
        let locked = self.lock_book.get(statement).map_or(0u128, |m| m.keys().fold(0u128, |a, v| a.saturating_add(weigh(v))));
        (locked.min(total).saturating_mul(10_000) / total) as u32
    }

    /// [`Self::lock_weight_bp`] for a pool payment (`0` for an object that is not a note spend).
    #[must_use]
    pub fn lock_weight_bp_of_tx(&self, tx: &PqTx) -> u32 {
        Self::lock_statement_of(tx).map_or(0, |(s, _)| self.lock_weight_bp(&s))
    }

    /// The locks this node holds for `statement` (stage 4 carries them as evidence; the pins read them).
    pub fn locks_held_for(&self, statement: &[u8; 32]) -> Vec<SpendLock> {
        self.lock_book.get(statement).map(|m| m.values().cloned().collect()).unwrap_or_default()
    }
}

#[cfg(test)]
mod fin_cert_direct_tests {
    use super::*;

    /// The queue already contains the verified committee replies. No fresh
    /// delivery should be necessary after the wallet starts watching.
    #[test]
    fn a_watched_payment_certifies_on_the_first_early_quorum_tick() {
        let mut n = Node::with_params(crate::node::tests::genesis_block(), crate::params::ChainParams::default()).unwrap();
        let ask = crate::spend_lock::LockAsk { tags: [[1; 32], [2; 32]], out0_cm: [3; 32], out1_cm: [4; 32], expiry: 9 };
        let statement = ask.statement();
        for i in 1..=3u8 {
            // This tests promotion after verification. The signature door is tested separately.
            let lock = SpendLock { pubkey: vec![i; 32], statement, expiry: ask.expiry, sig: Vec::new(), round: None };
            let voter = lock.voter().unwrap();
            n.admit_validator(voter, 2000, 0).unwrap();
            n.lock_early.push_back((voter, lock));
        }
        assert_eq!(n.lock_committee_of(&ask.tags[0]).len(), 3);
        n.lock_book_tick(None);
        assert_eq!(n.lock_early.len(), 3);
        n.want_locks(statement, ask);
        assert!(n.certs_held.is_empty() && n.certs_pooled.is_empty());
        n.lock_book_tick(None);
        assert!(n.lock_early.is_empty());
        assert_eq!(n.certs_held[&statement].locks.len(), 3);
        assert!(n.certs_pooled.contains(&statement));
        n.lock_book_tick(None);
        assert_eq!(n.certs_held.len(), 1);
    }

    /// ⭐⭐ FIN-CERT-DIRECT D4/D5 — A HELD CERTIFICATE STAYS OFF THE CHAIN FOR ITS OWN PAYMENT AND LEAVES ONLY FOR A CONFLICT. RED before
    /// D4: `maybe_certify` published every certificate (≈ 229 KB a payment on every node). The certified payment's own spend (its
    /// statement) publishes nothing; a spend of one of its tags under another statement takes it out of the held set and its index
    /// at once (published once, never twice).
    #[test]
    fn fin_cert_direct_a_held_certificate_leaves_only_for_a_conflicting_spend() {
        let mut n = Node::with_params(crate::node::tests::genesis_block(), crate::params::ChainParams::default()).expect("a node builds");
        let tags = vec![[7u8; 32], [8u8; 32]];
        let (o0, o1) = ([1u8; 32], [2u8; 32]);
        let statement = crate::spend_lock::statement_of(&tags, &o0, &o1);
        let cert = crate::spend_lock::LockCertificate { tags: tags.clone(), out0_cm: o0, out1_cm: o1, expiry: 99, locks: Vec::new() };
        for t in &tags {
            n.cert_tags.insert(*t, statement);
        }
        n.certs_held.insert(statement, cert);
        assert_eq!(n.cert_conflict_seen(&tags, &statement), 0, "⛔ the certified payment's own spend published its certificate");
        assert!(n.held_certificate(&statement).is_some(), "⛔ the certificate left the held set for its own payment");
        let rival = crate::spend_lock::statement_of(&[[7u8; 32], [9u8; 32]], &[3u8; 32], &[4u8; 32]);
        let _ = n.cert_conflict_seen(&[[7u8; 32], [9u8; 32]], &rival);
        assert!(n.held_certificate(&statement).is_none(), "⛔ a conflicting spend did not release the certificate to be published");
        assert!(n.cert_tags.is_empty(), "⛔ the released certificate's tags stayed in the index");
        assert_eq!(n.cert_conflict_seen(&[[7u8; 32], [9u8; 32]], &rival), 0, "⛔ one certificate published twice");
    }

    /// ⛔⛔ CANON-LOCK-CLOCK pin (A-F179, lane o1, 2026-12-01): under the constant chain a payment states ONE lock expiry — the epoch after the one
    /// its tag was proven for — and a lock on it is signable only while that epoch is the open one. RED before the fix on real nodes:
    /// run 17 (44adec43) had zero lock asks on either node and "the payment read FINAL … not within 300 s", because `lock_expiry_of` read the
    /// retired member tuple and answered `None` for every canon payment.
    #[test]
    fn canon_lock_clock_a_payment_states_one_expiry_and_is_signable_only_in_its_open_epoch() {
        assert!(crate::canon_chain::canon_live(), "PRECONDITION: this tree runs the constant chain");
        let n = Node::with_params(crate::node::tests::genesis_block(), crate::params::ChainParams::default()).expect("a node builds");
        let s = crate::pad::PadSecrets::of_seed(&[21u8; 32]);
        let d = |x: u64| -> crate::spend_frontier::Digest4 { core::array::from_fn(|i| x + i as u64) };
        let ctx = crate::pad::PadContext {
            word: 77 << usdm_decider::whir_rec_block::KEY_REFINE_BITS,
            end: d(1),
            now: d(1),
            r: d(2),
            epoch: 3,
            clock_ms: 1_800_000_000_000,
            weight: 4096,
            stamp_bits: 4,
            pair_units: 1,
            window_of: [0; 32],
        };
        let tx = crate::pad::pad_tx(&s, &ctx).expect("a canon-form payment");
        assert_eq!(crate::canon_chain::stated_epoch(&tx), 3, "CALIBRATION: the payment states epoch 3");
        assert_eq!(n.lock_expiry_of(&tx), Some(4), "⛔ A-F179: a canon payment states no lock expiry, so no lock is ever asked for it");
        assert!(n.lock_expiry_signable(4, 3), "⛔ a lock on a payment of the open epoch is not signable");
        assert!(!n.lock_expiry_signable(4, 4), "⛔ a lock was signable after its payment's epoch closed");
        assert!(!n.lock_expiry_signable(4, 2), "⛔ a lock was signable for an epoch not open yet");
        assert!(!n.lock_expiry_signable(5, 3), "⛔ a lock was signable for a lifetime past its payment's epoch");
    }

    /// ⭐⭐ LF-2 — A PAYEE'S NODE WATCHES A LAID PAYMENT BY ITS NOTE AND READS IT FINAL BY CERTIFICATE; A MEMBER KEEPS ONLY ITS OWN LOCK
    /// AFTER THE PAYMENT LEAVES ITS POOL. RED before LF-2: a node could want locks only for its own wallet's sends (pooled), and a
    /// member dropped every lock the moment the payment left its pool, so a payee — who finds its note only after the block lays the
    /// payment — had no payment to ask for and no member that still held a lock (run 35: the payee read FINAL only by work depth).
    #[test]
    fn lf2_a_payee_node_watches_a_laid_payment_by_its_note_and_a_member_keeps_only_its_own_lock() {
        assert!(crate::canon_chain::canon_live(), "PRECONDITION: this tree runs the constant chain");
        let mut n = Node::with_params(crate::node::tests::genesis_block(), crate::params::ChainParams::default()).expect("a node builds");
        let s = crate::pad::PadSecrets::of_seed(&[22u8; 32]);
        let d = |x: u64| -> crate::spend_frontier::Digest4 { core::array::from_fn(|i| x + i as u64) };
        let ctx = crate::pad::PadContext {
            word: 78 << usdm_decider::whir_rec_block::KEY_REFINE_BITS,
            end: d(1),
            now: d(1),
            r: d(2),
            epoch: 3,
            clock_ms: 1_800_000_000_000,
            weight: 4096,
            stamp_bits: 4,
            pair_units: 1,
            window_of: [0; 32],
        };
        let tx = crate::pad::pad_tx(&s, &ctx).expect("a canon-form payment");
        let cm = *Node::tx_output_cms(&tx).first().expect("CALIBRATION: the payment makes a note");
        let st = Node::spend_tuple_of(&tx).expect("CALIBRATION: a note spend");
        let statement = Node::lock_statement_of_tuple(&st).0;
        // (1) a note whose payment this node holds nowhere is not watched and is not final
        assert_eq!(n.final_by_certificate(&[cm]), vec![false]);
        assert!(n.own_lock_wants.is_empty() && n.watched_notes.is_empty(), "⛔ a payment held nowhere was watched");
        // (2) the payment laid in a block this node holds unfolded (never in its pool): watched, its committee asked, not final yet
        let mut b = crate::node::tests::genesis_block();
        b.tx_bodies = vec![postcard::to_allocvec(&tx).expect("the payment encodes")];
        n.unfolded_blocks.push(crate::block::IdBlock::new(b));
        assert!(n.mempool().iter().next().is_none(), "CALIBRATION: the payment is in no pool");
        assert_eq!(n.final_by_certificate(&[cm]), vec![false], "⛔ a payment with no certificate read final");
        assert_eq!(n.watched_notes.get(&cm), Some(&statement), "⛔ LF-2: the payee's node did not watch the laid payment that made its note");
        assert!(n.own_lock_wants.iter().any(|(s, a)| *s == statement && a.expiry == 4), "⛔ LF-2: the watched payment's committee is not asked");
        // (3) once a certificate is held for it, the note reads final
        n.certs_pooled.insert(statement);
        assert_eq!(n.final_by_certificate(&[cm]), vec![true], "⛔ LF-2: a certified payment's note did not read final");
        assert_eq!(n.final_by_certificate(&[[0x44u8; 32]]), vec![false], "⛔ an unrelated note read final");
        // (4) a member's book: when the payment leaves its pool (and is wanted by no one), ITS OWN lock is kept and still served;
        // another member's lock is not kept
        let other_statement = crate::spend_lock::statement_of(&[[1u8; 32], [2u8; 32]], &[3u8; 32], &[4u8; 32]);
        let (me, other) = ([0xaau8; 32], [0xbbu8; 32]);
        let mine = SpendLock { pubkey: me.to_vec(), statement: other_statement, expiry: 9, sig: Vec::new(), round: None };
        let theirs = SpendLock { pubkey: other.to_vec(), statement: other_statement, expiry: 9, sig: Vec::new(), round: None };
        // O1-INFINITY-REVIEWED: a test fixture of two locks in one in-memory book; nothing is persisted and nothing grows with the chain.
        let book = n.lock_book.entry(other_statement).or_default();
        book.insert(me, mine.clone()); // O1-INFINITY-REVIEWED: test fixture, two entries
        book.insert(other, theirs); // O1-INFINITY-REVIEWED: test fixture, two entries
        n.lock_book_tick(Some(me));
        assert!(!n.lock_book.contains_key(&other_statement), "CALIBRATION: a statement no pool holds and no one wants leaves the book");
        assert_eq!(n.own_locks_kept.len(), 1, "⛔ LF-2: the member's own lock was not kept after its payment left the pool");
        let a = crate::spend_lock::LockAsk { tags: [[1u8; 32], [2u8; 32]], out0_cm: [3u8; 32], out1_cm: [4u8; 32], expiry: 9 };
        let page = n.lock_ask_serve(&crate::spend_lock::lock_ask(&a));
        let back: Vec<SpendLock> = postcard::from_bytes(&page[8..]).expect("the answer decodes");
        assert_eq!(back.len(), 1, "⛔ LF-2: a late ask was not answered with the member's kept lock (or was answered with another's)");
        assert_eq!(back[0].pubkey, me.to_vec(), "⛔ a lock that is not this member's own was kept and served");
    }

    /// ⛔⛔ LF-2-OWN-LOCK — A PAYEE'S NODE THAT IS ITSELF A COMMITTEE MEMBER COUNTS ITS OWN KEPT LOCK WHEN ITS WALLET WATCHES THE LAID
    /// PAYMENT. RED before: the kept lock stayed in `own_locks_kept`, the book (all `maybe_certify` counts) held only the other members'
    /// locks, the ask schedule never asks this node itself, and run 37's payee held 1 of a 2-member committee's locks for 545 s.
    #[test]
    fn lf2_own_lock_a_payee_that_is_a_member_counts_its_own_kept_lock_when_it_watches_the_payment() {
        let mut n = Node::with_params(crate::node::tests::genesis_block(), crate::params::ChainParams::default()).expect("a node builds");
        let a = crate::spend_lock::LockAsk { tags: [[1u8; 32], [2u8; 32]], out0_cm: [3u8; 32], out1_cm: [4u8; 32], expiry: 9 };
        let statement = a.statement();
        let mine = SpendLock { pubkey: vec![0xaa; 32], statement, expiry: 9, sig: Vec::new(), round: None };
        let voter = mine.voter().expect("CALIBRATION: a lock names its voter");
        let elsewhere = SpendLock { statement: [0x5e; 32], ..mine.clone() };
        // the payment left this member's pool: its own locks are kept apart from the book (`lock_book_tick`)
        n.own_locks_kept.push_back(elsewhere);
        n.own_locks_kept.push_back(mine.clone());
        assert!(n.lock_book.is_empty(), "CALIBRATION: the book holds nothing for the laid payment");
        // its wallet watches the payment: the want comes back, and so must its own lock on THAT statement
        n.want_locks(statement, a.clone());
        assert_eq!(
            n.lock_book.get(&statement).and_then(|m| m.get(&voter)),
            Some(&mine),
            "⛔ LF-2-OWN-LOCK: the member's own kept lock is not counted for the payment its wallet watches"
        );
        assert_eq!(n.lock_book.len(), 1, "⛔ a kept lock on another statement entered the book");
        // the tick keeps it while the payment is wanted (`own_lock_wants` holds it like a pooled payment)
        n.lock_book_tick(Some(voter));
        assert!(n.lock_book.get(&statement).is_some_and(|m| m.contains_key(&voter)), "⛔ the tick dropped the wanted payment's own lock again");
    }

    /// ⭐⭐ FIN-CERT-DIRECT D2 — THE LOCK ASK IS EXACTLY ONE STATEMENT, AND A MEMBER ANSWERS ITS OWN LOCKS ON IT. An ask of another
    /// length or kind is no lock ask; a node holding no lock answers the tag alone; a held lock comes back whole; an own payment
    /// with a held certificate asks nothing more.
    #[test]
    fn fin_cert_direct_a_lock_ask_names_one_statement_and_is_answered_with_the_members_locks() {
        let a = crate::spend_lock::LockAsk { tags: [[5u8; 32], [6u8; 32]], out0_cm: [7u8; 32], out1_cm: [8u8; 32], expiry: 40 };
        let statement = a.statement();
        let ask = crate::spend_lock::lock_ask(&a);
        assert_eq!(ask.len(), crate::spend_lock::LOCK_ASK_BYTES, "CALIBRATION: an ask is 137 bytes, no payment in it");
        assert_eq!(crate::spend_lock::parse_lock_ask(&ask), Some(a.clone()));
        assert_eq!(crate::spend_lock::parse_lock_ask(&ask[..ask.len() - 1]), None, "⛔ a short ask was read");
        let mut other = ask.clone();
        other[0] = 33;
        assert_eq!(crate::spend_lock::parse_lock_ask(&other), None, "⛔ another kind was read as a lock ask");
        let mut n = Node::with_params(crate::node::tests::genesis_block(), crate::params::ChainParams::default()).expect("a node builds");
        assert_eq!(n.lock_ask_serve(&ask), crate::spend_lock::LOCK_PAGE_TAG.to_vec(), "⛔ a node holding no lock answered one");
        let lock = SpendLock { pubkey: vec![1u8; 8], statement, expiry: 9, sig: vec![2u8; 8], round: None };
        n.lock_book.entry(statement).or_default().insert([3u8; 32], lock.clone());
        let page = n.lock_ask_serve(&ask);
        let back: Vec<SpendLock> = postcard::from_bytes(&page[8..]).expect("the answer decodes");
        assert_eq!(back, vec![lock], "⛔ the member's lock did not come back whole");
        // A request can overtake the payment. Simulate the post-verification
        // queue only. No early answer counts locally before the payment arrives.
        n.lock_book.clear();
        let early = SpendLock { pubkey: vec![1u8; 8], statement, expiry: a.expiry, sig: vec![2u8; 8], round: None };
        let voter = early.voter().expect("fixture voter");
        n.lock_early.push_back((voter, early.clone()));
        for answer in [n.lock_ask_serve(&ask), n.lock_ask_serve_own(&ask, &voter)] {
            assert_eq!(postcard::from_bytes::<Vec<SpendLock>>(&answer[8..]).unwrap(), vec![early.clone()]);
        }
        let mut different = a.clone();
        different.expiry += 1;
        assert_eq!(n.lock_ask_serve(&crate::spend_lock::lock_ask(&different)).len(), 8);
        let mut other = voter;
        other[0] ^= 1;
        assert_eq!(n.lock_ask_serve_own(&ask, &other).len(), 8);
        assert!(n.lock_book.is_empty() && n.certs_held.is_empty());
        n.own_lock_wants.push_back((statement, a.clone()));
        n.certs_pooled.insert(statement);
        assert!(n.lock_asks_due(64).is_empty(), "⛔ a certified own payment kept asking");
        assert!(n.own_lock_wants.is_empty(), "⛔ a certified own payment stayed on the ask list");
    }

    /// ⭐⭐ FIN-PROMISE-FOLD (P3) — A CERTIFICATE COUNTS ONLY WITH ITS OWN PAYMENT CARRIED. The committee promises without judging
    /// validity, so a certificate binding a payment's tag to a statement nobody carried must make no honest spend lose (the griefing
    /// a promise alone would allow); once its own payment is carried in the window, the honest spend's tag is named certified away.
    #[test]
    fn fin_promise_fold_a_certificate_counts_only_with_its_own_payment_carried() {
        let mut n = Node::with_params(crate::node::tests::genesis_block(), crate::params::ChainParams::default()).expect("a node builds");
        let s = crate::pad::PadSecrets::of_seed(&[11u8; 32]);
        let d = |x: u64| -> crate::spend_frontier::Digest4 { core::array::from_fn(|i| x + i as u64) };
        let ctx = crate::pad::PadContext { word: 77 << usdm_decider::whir_rec_block::KEY_REFINE_BITS, end: d(100), now: d(200), r: d(300), epoch: 3, clock_ms: 1_800_000_000_000, weight: 4096, stamp_bits: 4, pair_units: 1, window_of: [0; 32] };
        let tx = crate::pad::pad_tx(&s, &ctx).expect("a tree-form payment");
        let (_, tags) = Node::lock_statement_of(&tx).expect("CALIBRATION: the payment states a lock statement");
        let mut block = crate::node::tests::genesis_block();
        block.tx_bodies = vec![postcard::to_allocvec(&tx).expect("encodes")];
        let rival = crate::spend_lock::statement_of(&tags, &[9u8; 32], &[8u8; 32]);
        n.certified_ring.push_back((1, tags[0], rival));
        let _ = &block;
        assert!(n.certified_list_for(0, 1).is_empty(), "⛔ P3: a certificate whose own payment was never carried was listed");
        n.carried_statements.push_back((1, rival));
        n.cert_out0.insert(rival, [8u8; 32]); // FIN-CERT-LIST: the certified payment's own first output (not this payment's)
        assert_eq!(n.certified_list_for(0, 1).len(), 1, "⛔ a certificate with its payment carried was not listed");
    }
}
