// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ A-F114 — THE ONE ABSENCE CARRIER (moved here from the wallet's `canon_carrier.rs`, byte for byte, so the wallet and a
//! node's own custody, its DefiSlots cover carrier, run ONE implementation, docs/SPENT-SET-GROWTH-DEEP-AUDIT-20261122.md). A
//! fixed list of [`WALLET_SLOTS`] entries `(nullifier lanes, leaf)` follows the canonical tag chain's records, one leaf and
//! one merge a record (`usdm_agg::absence_u`); an entry joins before the record that makes it, leaves at the record that
//! spends it, and a spend proves the wrapper the node's door checks (`Node::canon_absence_refusal`).
//! AI RESISTANT: (a), every value a door accepts from it is a proof the door checks.
//! SAFE AT SCALE: one carrier of the family's one size per list; no term in the bonded set or the height.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use usdm_agg::absence_ssa::{Entry, Lanes};
use usdm_agg::absence_u::{empty_entry, prove_epochs, prove_merge, prove_reshape, prove_spend, UProof};
use usdm_agg::span_chain::SpanRecord as Record;

/// Slots of one list (the family shape's entry count). ⭐ A-F114: ONE note a list, so a list costs what its one note does.
/// MEASURED (`absence_ssa::tests::s2`, `absence_u::tests::u5`): a leaf takes ≈ 2^11 rows × slots × records, and a list proves
/// one leaf and one merge (~6.3 s on this Mac) per absorb whatever its slots hold. Sixteen slots over one record cost ~6.3 s
/// a record even for a wallet holding one note, which cannot keep pace with a record every ~3.5 s. One slot over a
/// [`SPAN`]-record leaf costs ~6.3 s per sixteen records, ~0.39 s a record per note held.
pub const WALLET_SLOTS: usize = 1;

/// Records one leaf spans. ⭐ B1: one whole span of the chain's span form, aligned to the chain (a leaf proves records
/// `16s .. 16s + 15`, the span step its last), so every carrier's ends fall on the chain's own span ends. Stated cost: a
/// note just made is spendable once the span holding its making record closes, at most SPAN records later.
pub const SPAN: usize = usdm_agg::span_chain::SPAN_FIXED_RECORDS;

/// ⭐ B1 (plan §20) — the records one carrier LEAF proves: one whole aligned epoch of [`SPAN`]-record spans. MEASURED why a
/// leaf is an epoch, not a span: a leaf costs the family's 2^15 rows whatever its own work (8.5 s for one 16-record span,
/// 530 ms a record), and an epoch's 32 spans fit the same rows. A carrier starts, buffers and proves on epoch boundaries.
pub const EPOCH: usize = usdm_agg::span_chain::EPOCH_FIXED_RECORDS;

/// ⛔⛔ A-F229 (lane eco, 2026-12-06; net/findings.tsv) — DOES A CARRIER TAKE RECORD `i` NOW, given the node's `settled` bound (the first
/// index not stepped at or under its final fold step, `Node::canon_settled_next`) and its `close_settled` bound (the first index its
/// rewind ring can still reach, `Node::canon_close_settled_next`), and whether every list of the carrier holds a PROVEN claim (`proven`).
/// The one rule the wallet's follower reads for every record of a page.
/// - Every record waits for `settled` (CARRIER-SETTLED, 2026-11-27: the node re-folds its newest steps as blocks arrive).
/// - An epoch's CLOSING record of a PROVEN carrier is taken at `settled` like any other. The node refuses a spend stating an epoch
///   once its newest record is past that epoch's close (`canon_absence_window_refusal_at`, SOUND: the spend's tag must land in its
///   stated epoch), so a carrier that holds the close back states the closed epoch and every send it makes is refused until it
///   closes. MEASURED (A-F229, real nodes on 110f64d09): holding every close back to `close_settled` (REWIND_RETAIN = 128 steps under
///   the newest) refused every send for 128 of each 512 records. A re-fold across a close taken at `settled` is undone by
///   [`CanonCarrier::rewind_prev`] (SOLSTICE M6: the state before the close, every note kept, the proof kept) and re-read: one
///   epoch's proof again (~8 s measured u7), and the notes it held keep standing through the undo.
/// - The closing record of a carrier with NO proven claim (the first close from a genesis start) waits for `close_settled`
///   (CARRIER-CLOSE-SETTLED, MEASURED 2026-11-29 on 92d21c07): an undo there leaves no list proven, so no note stands, and re-folds
///   1 to 22 records deep undid that close again and again ("0 slot(s) held, 70 pending"). It costs nothing a person sees: before its
///   first close such a carrier has no proven list, so it cannot spend anyway.
/// LONG-TERM: a pure function of three numbers; nothing is stored, nothing grows. SCALE: a constant per record.
/// AI RESISTANT: (b) code — a node serving false bounds only makes a carrier wait, re-read or undo; every record is still checked against
/// the carrier's own stepping, and the node's door decides every spend.
#[must_use]
pub fn carrier_takes(i: u64, settled: u64, close_settled: u64, proven: bool) -> bool {
    let closes = (i + 1) % EPOCH as u64 == 0;
    i < settled && (!closes || proven || i < close_settled)
}

/// ⭐ CERT-SETTLE-CARRY T3 — a spend's WINDOW ANCHOR: a recent block X0 (in the past of the block that will carry the spend) and the rows
/// of its unfolded window — every block in X0's past within the record path's wait, `(block id, root of its published outputs)`, as the
/// node serves them (`Node::cert_window_rows`). Every spend states one, so a spend of a record's note and of a window block's note look
/// alike; X0 all-zero with no rows is the EMPTY window (a spend that names none).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowAnchor {
    pub x0: [u8; 32],
    pub rows: Vec<([u8; 32], Lanes)>,
}

impl WindowAnchor {
    /// The window's root `W` (`span_chain::block_window_root`).
    pub fn w(&self) -> Result<Lanes, String> {
        usdm_agg::span_chain::block_window_root(&self.rows).ok_or_else(|| "the spend's window does not build".into())
    }
}

/// The wallet's carrier.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CanonCarrier {
    /// The fixed-length list: each slot a note's (nullifier lanes, leaf) or an empty entry.
    pub slots: Vec<Entry>,
    /// Notes received but not yet made in a followed record: they take an empty slot before that record.
    pub pending: Vec<Entry>,
    /// The ONE running carrier over every record followed since `start` (none before the first record).
    pub carrier: Option<Vec<u8>>,
    /// The chain value the next record starts from, and the created bits there.
    pub end: Lanes,
    pub f_end: Vec<bool>,
    /// The next record index this carrier has NOT yet proven: the first record of the span being gathered.
    pub next_index: u64,
    /// Records a leaf spans for this carrier ([`SPAN`] by default; a test may run one).
    #[serde(default = "default_span")]
    pub span: usize,
    /// The records of the span being gathered (from `next_index`). Not saved: after a reload the follower reads them
    /// again from `next_index`, which the node's window still holds.
    #[serde(skip)]
    // Public open records are immutable. A wallet page and all of its
    // lists share one payload per record. Rollback removes only the
    // list's reference. Restart re-reads this non-persisted buffer.
    pub buffer: Vec<Arc<Record>>,
    /// ⭐ PERFECT-CHAIN B4b (docs/PERFECT-CHAIN-B4-DELEGATION-DEEP-AUDIT-20261123.md, layer 5) — the carrier as it stood when its
    /// note was ENROLLED with a keeper: the proof, its end, the next record and the bits there. A wallet back from beyond
    /// the node's window rejoins from it ([`Self::rejoin`]). `None`: not enrolled.
    #[serde(default)]
    pub anchor: Option<Anchor>,
    /// ⛔ SOLSTICE M6 (lane speed5-b4, 2026-11-23) — THE CARRIER AS IT STOOD BEFORE ITS LAST EPOCH WAS PROVEN, so a canonical-chain
    /// REORG across that close is undone instead of freezing the note. MEASURED (2-node rig on cac69c45): the node's fold re-ordered
    /// 26 records from ordinal 9 (and five more times), its canonical ring rewound (`Node::canon_rewind_from`), and a wallet that had
    /// already absorbed those records kept their old ends: every spend was refused "the spend's newest record is not a record end
    /// this node's window holds" (142 times) and its carrier never moved again. The node rewinds at most `Node::REWIND_RETAIN`
    /// (128) records, less than one EPOCH (512), so ONE snapshot covers every rewind it makes; a deeper one is the node's own
    /// stale-spine re-anchor. SCALE: one carrier's state beside the carrier, a constant. cons: the saved file holds two proofs.
    #[serde(default)]
    pub prev: Option<Box<CarrierState>>,
}

/// ⛔ SOLSTICE M6 — a carrier's proven state (everything but the open buffer and the snapshot itself).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CarrierState {
    pub slots: Vec<Entry>,
    pub pending: Vec<Entry>,
    pub carrier: Option<Vec<u8>>,
    pub end: Lanes,
    pub f_end: Vec<bool>,
    pub next_index: u64,
}

/// ⭐ B4b — a carrier's state at its enrolment with a keeper.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Anchor {
    pub carrier: Vec<u8>,
    pub end: Lanes,
    pub next_index: u64,
    pub f_end: Vec<bool>,
    /// The keeper's slot id for this note (`keeper::key_id`), what the wallet asks by.
    #[serde(default)]
    pub keeper: [u8; 32],
    /// ⭐ B4 (plan §2.2) — the COMMITTEE that holds this note: every keeper that took the enrolment (each a node URL), so no one
    /// keeper's loss strands it; a rejoin takes the first whose proof merges.
    #[serde(default)]
    pub keepers: Vec<String>,
    /// ⭐⭐ A-F120 K1 — the enrolment carried the owner's proof of a real note (`absence_u::prove_enrol`), so its keepers hold it until
    /// it is SPENT. `false` (and every anchor saved before K1): held for a paid term only, and the wallet enrols it again with a proof.
    #[serde(default)]
    pub proven: bool,
}

fn default_span() -> usize {
    SPAN
}

// A-F120. One wallet page can close the same epoch for hundreds of lists.
// Share only the public calculation for byte-identical histories at the same
// starting state. The value dies at the end of this record. A rewind, restart
// or join always computes from its own records. No list proof is cached here.
struct EpochClose {
    start: Lanes,
    records: Vec<Arc<Record>>,
    epoch: usdm_agg::epoch_chain::PreparedEpoch,
    end: Lanes,
}

impl EpochClose {
    fn matches(&self, start: &Lanes, records: &[Arc<Record>]) -> bool {
        &self.start == start && self.records == records
    }

    fn for_records(slot: &mut Option<Self>, start: Lanes, records: Vec<Arc<Record>>) -> Result<&Self, String> {
        if !slot.as_ref().is_some_and(|c| c.matches(&start, &records)) {
            // Materialize one contiguous slice only on a new close. The
            // existing comparison still checks the start and all record data.
            let rows: Vec<_> = records.iter().map(|r| (**r).clone()).collect();
            let epoch = usdm_agg::epoch_chain::epoch_rec(&start, &rows).ok_or("not one whole aligned epoch, or a malformed record")?;
            let end = usdm_agg::epoch_chain::step_g(&start, &epoch).ok_or("the epoch's close does not step")?;
            let epoch = usdm_agg::epoch_chain::PreparedEpoch::new(epoch).ok_or("the closed epoch could not be prepared")?;
            *slot = Some(Self { start, records, epoch, end });
        }
        slot.as_ref().ok_or_else(|| "missing epoch close".to_string())
    }
}

impl CanonCarrier {
    /// A carrier that starts at the chain value `start` (the end of record `next_index - 1`, or the chain's genesis).
    #[must_use]
    pub fn starting_at(start: Lanes, next_index: u64) -> Self {
        let slots = (0..WALLET_SLOTS as u64).map(empty_entry).collect();
        Self { slots, pending: Vec::new(), carrier: None, end: start, f_end: vec![false; WALLET_SLOTS], next_index, span: SPAN, buffer: Vec::new(), anchor: None, prev: None }
    }

    /// ⛔ SOLSTICE M6 — keep this carrier's proven state before an epoch proof (see [`Self::prev`]).
    fn save_prev(&mut self) {
        self.prev = Some(Box::new(CarrierState {
            slots: self.slots.clone(),
            pending: self.pending.clone(),
            carrier: self.carrier.clone(),
            end: self.end,
            f_end: self.f_end.clone(),
            next_index: self.next_index,
        }));
    }

    /// ⛔ SOLSTICE M6 — UNDO the last epoch proof: the chain reorganized across that close (the node's end of record
    /// `next_index - 1` is no longer this carrier's `end`). Returns `false` when no snapshot is held (nothing proven yet, or a
    /// second rewind past the one the snapshot covers): the follower then reports it, never follows a dead branch.
    pub fn rewind_prev(&mut self) -> bool {
        let Some(p) = self.prev.take() else { return false };
        let p = *p;
        // ⛔ AN UNDO NEVER FORGETS A NOTE (lane livewedge, 2026-11-26; main 3a00d90d): registration is the wallet's own knowledge,
        // not the chain's, and the saved state is older than it — every note held before the undo that the restored slots do not
        // hold goes back to pending. MEASURED why (testnet gate 20261126-030735): an undo restored a pending list from before the
        // send's registration and the send was refused "this note is in no carrier list (it was never registered)".
        let held: Vec<Entry> = (0..self.slots.len())
            .filter(|&j| self.slots[j] != empty_entry(j as u64))
            .map(|j| self.slots[j])
            .chain(self.pending.iter().copied())
            .collect();
        self.slots = p.slots;
        self.pending = p.pending;
        for e in held {
            if !self.slots.contains(&e) && !self.pending.contains(&e) {
                self.pending.push(e);
            }
        }
        self.carrier = p.carrier;
        self.end = p.end;
        self.f_end = p.f_end;
        self.next_index = p.next_index;
        self.buffer.clear();
        true
    }

    /// ⭐ B4b — A KEEPER'S CARRIER for the note whose nullifier lanes are `nf`, from the enrolling wallet's end `start` (an
    /// epoch close, `next_index` its next record): its one slot is `(nf, keeper_leaf())`, never created, so the keeper
    /// follows the note's absence without ever learning which output made it.
    #[must_use]
    pub fn keeper_of(nf: Lanes, beta: usdm_decider::hiding_decider::Fa4, start: Lanes, next_index: u64) -> Self {
        let mut c = Self::starting_at(start, next_index);
        c.slots = vec![(nf, usdm_agg::absence_u::keeper_leaf(), beta)]; // ⭐ B4 layer 7: the note's bucket keys its tags
        c.f_end = vec![false]; // one bit a slot: the epoch leaf refuses a list whose bits are not its entries' (`native`)
        c
    }

    /// ⭐ B4b — prove up to [`usdm_agg::epoch_chain::LEAF_EPOCHS`] whole epochs at once (a keeper's flush): `eps` must start at
    /// this carrier's next epoch. Returns `Ok(true)` when slot 0's note is SPENT in one of them (its epoch tag is a tag of that
    /// epoch: a keeper then drops it, nothing is proven), `Ok(false)` when proven. Only for a carrier with no buffered record.
    pub fn absorb_epochs(&mut self, eps: &[usdm_agg::epoch_chain::EpochRec]) -> Result<bool, String> {
        if !self.buffer.is_empty() || eps.is_empty() || eps.len() > usdm_agg::epoch_chain::LEAF_EPOCHS {
            return Err("a multi-epoch leaf takes 1 ..= LEAF_EPOCHS whole epochs from a carrier with no open records".into());
        }
        if eps[0].epoch * EPOCH as u64 != self.next_index {
            return Err(format!("epoch {} is not this carrier's next ({})", eps[0].epoch, self.next_index / EPOCH as u64));
        }
        let (nf, beta) = (self.slots[0].0, self.slots[0].2);
        // ⭐ B4 layer 7: the note's tag in its bucket, the form its gate publishes; a light epoch holds only its bucket's run
        let spent_in = |e: &usdm_agg::epoch_chain::EpochRec| {
            let k = usdm_agg::absence_ssa::bucketed_lanes(&usdm_agg::epoch_tag::tag_lanes(&nf, e.epoch), beta);
            e.tags.contains(&k) || e.light.as_ref().is_some_and(|l| l.run.iter().any(|w| w.low.value == k)) // ⭐ SC6b: a run leaf's value
        };
        if eps.iter().any(spent_in) {
            return Ok(true);
        }
        let end = usdm_agg::absence_u::step_g(&self.end, eps).ok_or("the epochs' closes do not step")?;
        self.save_prev(); // ⛔ SOLSTICE M6
        let leaf = prove_epochs(&self.slots, self.end, &self.f_end, eps).ok_or("the epochs' leaf did not prove")?;
        let ap: UProof = postcard::from_bytes(&leaf).map_err(|e| e.to_string())?;
        self.carrier = Some(match &self.carrier {
            Some(c) => prove_merge(c, &leaf).ok_or("the epochs did not merge into the carrier")?,
            None => leaf,
        });
        self.f_end = ap.f_end;
        self.end = end;
        self.next_index += (eps.len() * EPOCH) as u64;
        Ok(false)
    }

    /// ⭐ B4b — mark this carrier ENROLLED at its present state (its note made, nothing open): the anchor a rejoin merges onto.
    pub fn enrol_here(&mut self, keeper: [u8; 32]) -> Result<(), String> {
        let c = self.carrier.clone().ok_or("nothing proven yet: the note's carrier has no claim to anchor")?;
        if !self.buffer.is_empty() || !self.f_end.first().copied().unwrap_or(false) {
            return Err("only a carrier at an epoch close that holds its note made is enrolled".into());
        }
        // an empty proof or a zero slot id is no anchor: a rejoin would merge onto nothing, or ask a keeper by a placeholder
        if c.is_empty() || keeper == [0u8; 32] {
            return Err("an empty carrier or a zero keeper id is no anchor".into());
        }
        self.anchor = Some(Anchor { carrier: c, end: self.end, next_index: self.next_index, f_end: self.f_end.clone(), keeper, keepers: Vec::new(), proven: false });
        Ok(())
    }

    /// ⭐ B4b — REJOIN from a keeper's proof (a wallet back from beyond the node's window): the keeper's carrier over
    /// `(nf, keeper_leaf())` from this carrier's anchor to `keeper_end` (next record `keeper_next`) is relabelled to this
    /// carrier's note and merged onto the anchor's proof. The merge refuses unless the keeper started at the anchor's end
    /// (the chain values meet), so a keeper's proof of another start, list or chain is refused; nothing is taken on its word.
    pub fn rejoin(&mut self, keeper_proof: &[u8], keeper_end: Lanes, keeper_next: u64) -> Result<(), String> {
        let a = self.anchor.clone().ok_or("this carrier was never enrolled with a keeper")?;
        let note = self.slots[0];
        let r = usdm_agg::absence_u::prove_relabel(keeper_proof, &[(note.0, usdm_agg::absence_u::keeper_leaf(), note.2)], &[note], &[true], &a.f_end)
            .ok_or("the keeper's proof does not relabel to this note")?;
        let merged = prove_merge(&a.carrier, &r).ok_or("the keeper's proof does not start at this carrier's anchor")?;
        let m: UProof = postcard::from_bytes(&merged).map_err(|e| e.to_string())?;
        let want: [u32; 8] = core::array::from_fn(|i| p3_field::PrimeField32::as_canonical_u32(&keeper_end[i]));
        if m.c_end != want {
            return Err("the keeper's proof does not end where it says".into());
        }
        self.carrier = Some(merged);
        self.end = keeper_end;
        self.next_index = keeper_next;
        self.f_end = a.f_end;
        self.buffer.clear();
        // ⭐⭐ U1e-i (d)(i): the ANCHOR STAYS — the keeper's running proof always starts at the enrolment's end, so every later step
        // is one more relabel and one merge onto the same anchor (a constant a note an epoch at any width), never a re-enrolment
        Ok(())
    }

    /// The next record this carrier expects to be handed: the first after the span being gathered.
    #[must_use]
    pub fn expects(&self) -> u64 {
        self.next_index + self.buffer.len() as u64
    }

    /// The same carrier with a leaf spanning `span` records (a test runs one).
    #[must_use]
    pub fn with_span(mut self, span: usize) -> Self {
        self.span = span.max(1);
        self
    }

    fn reshape(&mut self, new: Vec<Entry>, replaced: Vec<bool>) -> Result<(), String> {
        if let Some(c) = &self.carrier {
            let r = prove_reshape(c, &self.slots, &new, &replaced).ok_or("the reshape did not prove")?;
            self.carrier = Some(r);
        } // nothing proven yet: the list simply starts as `new`
        for (f, r) in self.f_end.iter_mut().zip(&replaced) {
            if *r {
                *f = false;
            }
        }
        // ⭐ B4 (plan §2.5) — AN ENROLMENT BELONGS TO ITS NOTE: a slot whose note leaves (spent) or arrives (a change note, a
        // payment) drops the anchor, so the slot's new note enrols on its own (the follower enrols every proven note with no
        // anchor: anonymous, delayed) and a rejoin never merges another note's keeper proof. MEASURED by reading why: the anchor
        // sat on the LIST, so a change note taking its spent note's slot was never enrolled. Re-keying the keeper's slot inside
        // the spend would show the keeper which note became which; a separate enrolment does not.
        if replaced.iter().any(|r| *r) {
            self.anchor = None;
        }
        self.slots = new;
        Ok(())
    }

    /// Follow record `index` (its tags and outputs as the chain absorbs them). Records must arrive in order; the carrier
    /// proves them a span at a time (`span` records a leaf).
    pub fn absorb(&mut self, index: u64, rec: &Record) -> Result<(), String> {
        self.absorb_record(index, Arc::new(rec.clone()), &mut None)
    }

    /// Follow one served record on the wallet's detached page copy. Every list
    /// still proves its own state and checks its close before the page can install.
    pub fn absorb_checked(lists: &mut [Self], index: u64, rec: &Record, want: Lanes) -> Result<(), String> {
        let mut close = None;
        let shared = Arc::new(rec.clone());
        for c in lists {
            c.absorb_record(index, Arc::clone(&shared), &mut close)?;
            if c.buffer.is_empty() && c.end != want {
                return Err(format!("record {index}'s chain end is not the one this carrier computes: the node serves another chain"));
            }
        }
        Ok(())
    }

    fn absorb_record(&mut self, index: u64, rec: Arc<Record>, close: &mut Option<EpochClose>) -> Result<(), String> {
        let want = self.next_index + self.buffer.len() as u64;
        if index != want {
            return Err(format!("record {index} out of order: this carrier expects {want}"));
        }
        if self.buffer.is_empty() && index % EPOCH as u64 != 0 {
            return Err(format!("record {index} is not an epoch's first: a carrier follows whole epochs of the chain"));
        }
        self.buffer.push(rec);
        // ⭐ B1: a leaf is one whole epoch of the chain, whatever `span` a saved carrier names
        if self.buffer.len() < EPOCH {
            return Ok(());
        }
        let recs = std::mem::take(&mut self.buffer);
        self.absorb_span(recs, close)
    }

    /// ⭐ SOLSTICE SC7 (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC6/SC7") — ABSORB ONE WHOLE EPOCH BUILT ACROSS SHARDS (k > 1):
    /// `ep` carries every shard's close (`shards`), the tags of each shard this list's notes are tagged on (`tags`/`more`) and the
    /// records of every shard a pending note may have been made by. The same slot rules as one chain's epoch (a spent note leaves
    /// its slot, a pending note the epoch makes joins an empty one), each note read on its OWN tag shard
    /// (`epoch_chain::shard_of_bucket`), then one leaf over the combined close. Only for a carrier with no buffered record, at
    /// its next epoch.
    pub fn absorb_epoch_rec(&mut self, ep: &usdm_agg::epoch_chain::EpochRec) -> Result<(), String> {
        if !self.buffer.is_empty() || ep.epoch * EPOCH as u64 != self.next_index {
            return Err(format!("epoch {} is not this carrier's next ({}), or it holds open records", ep.epoch, self.next_index / EPOCH as u64));
        }
        self.save_prev(); // ⛔ SOLSTICE M6
        let k_sh = ep.shards.len().max(1);
        let e = ep.epoch;
        let tag_in = |en: &Entry| {
            let t = usdm_agg::absence_ssa::bucketed_lanes(&usdm_agg::epoch_tag::tag_lanes(&en.0, e), en.2);
            let s = usdm_agg::epoch_chain::shard_of_bucket(u64::from(p3_field::PrimeField32::as_canonical_u32(&en.2)), k_sh);
            ep.tags_of(s).is_some_and(|ts| ts.contains(&t))
        };
        let out_in = |leaf: &Lanes| ep.records_by_shard().iter().any(|(_, rs)| rs.iter().any(|r| r.contains(leaf)));
        let k = self.slots.len();
        let mut new = self.slots.clone();
        let mut replaced = vec![false; k];
        for j in 0..k {
            if self.f_end[j] && tag_in(&self.slots[j]) {
                new[j] = empty_entry(j as u64);
                replaced[j] = true;
            }
        }
        let made: Vec<Entry> = self.pending.iter().copied().filter(|(_, leaf, _)| out_in(leaf)).collect();
        let joining: Vec<Entry> = made.iter().copied().filter(|en| !tag_in(en)).collect();
        for en in &joining {
            let slot = (0..k).find(|&j| new[j] == empty_entry(j as u64)).ok_or("every slot is held: a second list is needed")?;
            new[slot] = *en;
            replaced[slot] = true;
        }
        self.pending.retain(|en| !made.contains(en));
        if replaced.iter().any(|r| *r) {
            self.reshape(new, replaced)?;
        }
        let end = usdm_agg::epoch_chain::step_g(&self.end, ep).ok_or("the epoch's combined close does not step")?;
        let leaf = prove_epochs(&self.slots, self.end, &self.f_end, std::slice::from_ref(ep)).ok_or("the epoch's leaf did not prove")?;
        let ap: UProof = postcard::from_bytes(&leaf).map_err(|e| e.to_string())?;
        self.carrier = Some(match &self.carrier {
            Some(c) => prove_merge(c, &leaf).ok_or("the epoch did not merge into the carrier")?,
            None => leaf,
        });
        self.f_end = ap.f_end;
        self.end = end;
        self.next_index += EPOCH as u64;
        Ok(())
    }

    fn absorb_span(&mut self, recs: Vec<Arc<Record>>, close: &mut Option<EpochClose>) -> Result<(), String> {
        // Time the existing stages only in a simulation. Emit no inputs.
        let mut stage = usdm_agg::tree_ssa::sim_double_armed().then(std::time::Instant::now);
        let mut lap = || stage.as_mut().map_or(0, |t| {
            let now = std::time::Instant::now();
            now.duration_since(std::mem::replace(t, now)).as_micros()
        });
        self.save_prev(); // ⛔ SOLSTICE M6: a reorg across this close is undone from here
        let k = self.slots.len();
        // ⭐ PERFECT-CHAIN B4 — a record files a note's EPOCH TAG `τ_e(nf)` (the epoch the record is in), never its nullifier:
        // an entry's nf is private, so a spent note is found by its tag for THIS epoch (the same key the leaf proves absent,
        // `span_chain`'s `epoch_tag::tag_lanes(nf, e)`). Reading the raw nf here found no spend under B4, so a spent note kept
        // its slot and the epoch's leaf could not prove: the carrier stopped following the chain.
        let e = self.next_index / EPOCH as u64;
        // ⭐ B4 layer 7: an entry's tag in its bucket, the form its gate publishes
        let tag_in = |en: &Entry| {
            let t = usdm_agg::absence_ssa::bucketed_lanes(&usdm_agg::epoch_tag::tag_lanes(&en.0, e), en.2);
            recs.iter().any(|r| r.tags.contains(&t))
        };
        let out_in = |leaf: &Lanes| recs.iter().any(|r| r.leaves.contains(leaf));
        let mut new = self.slots.clone();
        let mut replaced = vec![false; k];
        // a created note whose nullifier the span carries was spent in it: its slot leaves first
        for j in 0..k {
            if self.f_end[j] && tag_in(&self.slots[j]) {
                new[j] = empty_entry(j as u64);
                replaced[j] = true;
            }
        }
        // a pending note the span makes takes an empty slot first; one made AND spent inside the span never needs a
        // wrapper, and a span leaf cannot hold it, so it leaves the pending list without joining
        let made: Vec<Entry> = self.pending.iter().copied().filter(|(_, leaf, _)| out_in(leaf)).collect();
        let joining: Vec<Entry> = made.iter().copied().filter(|en| !tag_in(en)).collect();
        for e in &joining {
            let slot = (0..k).find(|&j| new[j] == empty_entry(j as u64)).ok_or("every slot is held: a second list is needed")?;
            new[slot] = *e;
            replaced[slot] = true;
        }
        self.pending.retain(|e| !made.contains(e));
        let scan = lap();
        if replaced.iter().any(|r| *r) {
            self.reshape(new, replaced)?;
        }
        // ⭐ PERFECT-CHAIN B4b — the epoch as the carrier chain reads it (its tags, leaves and `c''` from this carrier's end,
        // the previous close), and its CLOSE `G`, which is the record end the node holds for the epoch's last record
        let reshape = lap();
        let closed = EpochClose::for_records(close, self.end, recs)?;
        let prepare = lap();
        // ⭐ B1b — A LIST OF EMPTY SLOTS STILL PROVES ITS EPOCH. It once proved nothing and dropped its carrier; but a note made
        // in the open epoch spends from SOME claim ending at the last closed epoch (`spend_note`, the made tail), and a
        // wallet holding no proven note has only this one. cons: one epoch leaf (~8.3 s MEASURED u7) every 512 records for
        // a wallet's first list even when it holds nothing; the wallet keeps only its first list when empty.
        let _ = k;
        let leaf = closed.epoch.prove_epochs(&self.slots, self.end, &self.f_end).ok_or("the epoch's leaf did not prove")?;
        let ap: UProof = postcard::from_bytes(&leaf).map_err(|e| e.to_string())?;
        let prove = lap();
        self.carrier = Some(match &self.carrier {
            Some(c) => prove_merge(c, &leaf).ok_or("the span did not merge into the carrier")?,
            None => leaf,
        });
        let merge = lap();
        if scan + reshape + prepare + prove + merge >= 50_000 {
            eprintln!("[sim-span-us] {scan} {reshape} {prepare} {prove} {merge}");
        }
        self.f_end = ap.f_end;
        self.end = closed.end;
        self.next_index += closed.records.len() as u64;
        Ok(())
    }

    /// ⭐ B1b — the chain value after the newest record this carrier holds in its open epoch (the buffer), stepped HERE from
    /// its own proven end: each record step, and a span step at each span the buffer closes. `self.end` when the buffer is
    /// empty. This carrier never takes a node's word for it.
    #[must_use]
    pub fn open_end(&self) -> Option<Lanes> {
        self.open_end_until(None)
    }

    /// A prepared wallet payment can refer to a shorter prefix after new
    /// records arrive. A rewind must remove every replaced endpoint. Walk
    /// only this open epoch, keeping no extra history across restarts.
    #[must_use]
    pub fn contains_open_point(&self, end: Lanes, now: Lanes) -> bool {
        self.end == end && (now == end || self.open_end_until(Some(now)) == Some(now))
    }

    fn open_end_until(&self, target: Option<Lanes>) -> Option<Lanes> {
        let mut c = self.end;
        let mut span_tags: Vec<Lanes> = Vec::new();
        for r in &self.buffer {
            c = usdm_agg::span_chain::record_step(&c, r)?;
            span_tags.extend(r.tags.iter().copied());
            if usdm_agg::span_chain::closes(r.index) {
                c = usdm_agg::span_chain::span_step_of(&c, &usdm_agg::span_chain::span_root(&span_tags)?, usdm_agg::span_chain::span_of(r.index));
                span_tags.clear();
            }
            if target == Some(c) {
                break;
            }
        }
        Some(c)
    }

    /// ⭐ B1b — the open epoch's window root `R` over the buffered records' leaf roots (what every node computes from its
    /// window for the same records).
    #[must_use]
    pub fn open_root(&self) -> Option<Lanes> {
        let ls: Vec<Lanes> = self.buffer.iter().map(|r| usdm_agg::span_chain::leaves_root(&r.leaves)).collect::<Option<_>>()?;
        usdm_agg::span_chain::window_root(&ls)
    }

    /// ⭐ CERT-SETTLE-CARRY T3 — the stated tail root `R* = comp(R, W)` for an open-epoch root `R` under `win` (`span_chain::tail_root_star`).
    fn star(r: &Lanes, win: &WindowAnchor) -> Result<Lanes, String> {
        Ok(usdm_agg::span_chain::tail_root_star(r, &win.w()?))
    }

    /// ⭐ B1b — THE SPEND OF A NOTE, wherever this carrier knows it from: a slot it holds made (its F bit, the held tail) or a
    /// record of its open epoch (the made tail: the note's walk to `R`, from this carrier's own proven claim, whatever its
    /// list holds). Returns `(wrapper, end, now, R)`: the carrier's end, the open epoch's end and its root, the statement the
    /// node's door checks against its own window.
    /// ⭐ B4: also returns the epoch the carrier's end opens (the one the spend states and its carrier's tag blocks read).
    /// ⭐ T3: `win` is the spend's window anchor (a recent block X0 and its unfolded window's rows, `WindowAnchor`); the stated root is
    /// `R* = comp(R, W)`, so a note of the records and a note of the window give wrappers of one shape.
    pub fn spend_note(&self, note: Entry, blind: Lanes, win: &WindowAnchor) -> Result<(Vec<u8>, Lanes, Lanes, Lanes, u64), String> {
        let c = self.carrier.as_ref().ok_or("nothing proven yet: the carrier's first epoch has not closed")?;
        if let Some(j) = (0..self.slots.len()).find(|&j| self.slots[j] == note && self.f_end[j]) {
            // ⭐ PERFECT-CHAIN B7 (audit L1) — A HELD NOTE STATES NO SYNC POINT: `now = end` and the empty window's root, the
            // one value every spend of the epoch states. The door scans every record after `end` whatever `now` says
            // (`spent_after(nf, t)`), so the open window adds nothing to a held note's check, and stating how far this
            // wallet had followed would fingerprint it across its spends. Only a note MADE in the open epoch needs `now` (its
            // walk to `R`, below).
            let r0 = crate::canon_chain::held_root(&win.w()?).ok_or("the empty window's root does not build")?; // ⭐ A-F150: the door's rule
            let w = prove_spend(&self.slots, j, c, blind, &usdm_agg::absence_u::Tail::held(r0)).ok_or("the spend wrapper did not prove")?;
            return Ok((w, self.end, self.end, r0, self.open_epoch()));
        }
        let now = self.open_end().ok_or("the open epoch's records do not step")?;
        let r = self.open_root().ok_or("the open epoch's window does not build")?;
        let leaves: Vec<Vec<Lanes>> = self.buffer.iter().map(|rec| rec.leaves.clone()).collect();
        let at = leaves.iter().enumerate().find_map(|(ri, l)| l.iter().position(|x| *x == note.1).map(|p| (ri, p)));
        let Some((ri, p)) = at else {
            return Err("this note is not made in the carrier's proven epochs nor in its open epoch yet".into());
        };
        let w_root = win.w()?;
        let (index, path) = usdm_agg::span_chain::tail_star_path_record(&leaves, ri, p, &w_root).ok_or("the note's walk does not build")?;
        let rs = usdm_agg::span_chain::tail_root_star(&r, &w_root);
        let tail = usdm_agg::absence_u::Tail::made(rs, note, index, path);
        let w = prove_spend(&self.slots, 0, c, blind, &tail).ok_or("the spend wrapper did not prove")?;
        Ok((w, self.end, now, rs, self.open_epoch()))
    }

    /// ⭐⭐ SAT-PRIV step 4 — A DUMMY LEG B's WRAPPER over this carrier (`usdm_agg::absence_u::prove_dummy_spend`): the dummy leaf K, its
    /// nullifier `nf_b = P(seed_b, K)`, the payment's bucket word `beta`, its cross-bind blind `blind` (lane 0 = 1, the dummy bit) and
    /// the SAME window root `r` (R*) its leg A's wrapper states, so the two wrappers name one end, one root and one epoch
    /// (`canon_chain::canon_payment_legs`). The dummy is in no record, so the wrapper's membership laws are exempt in its own ZK proof.
    pub fn spend_dummy(&self, nf_b: Lanes, beta: usdm_decider::hiding_decider::Fa4, blind: Lanes, r: Lanes) -> Result<Vec<u8>, String> {
        let c = self.carrier.as_ref().ok_or("nothing proven yet: the carrier's first epoch has not closed")?;
        usdm_agg::absence_u::prove_dummy_spend(&self.slots, c, nf_b, beta, blind, r).ok_or_else(|| "the dummy leg's wrapper did not prove".to_string())
    }

    /// ⭐ SOLSTICE SC7 — THE SPEND OF A NOTE MADE IN THE OPEN EPOCH ON ANOTHER SHARD (k > 1): `recs` are that MAKING shard's records
    /// of the open epoch so far (from its first) and `now` the end of the newest (its shard chain's, as served — the door checks it
    /// and `R` against that shard's own window, `Node::open_window`, so a wrong page only gets the spend refused). The walk is to
    /// `R` over `recs`' leaf roots, from this carrier's proven claim (its end the combined close). Returns `(wrapper, end, now, R,
    /// epoch)` as [`Self::spend_note`].
    pub fn spend_note_in(&self, note: Entry, blind: Lanes, recs: &[Record], now: Lanes, win: &WindowAnchor) -> Result<(Vec<u8>, Lanes, Lanes, Lanes, u64), String> {
        let c = self.carrier.as_ref().ok_or("nothing proven yet: the carrier's first epoch has not closed")?;
        let ls: Vec<Lanes> = recs.iter().map(|r| usdm_agg::span_chain::leaves_root(&r.leaves)).collect::<Option<_>>().ok_or("a record past its shape")?;
        let r = usdm_agg::span_chain::window_root(&ls).ok_or("the open epoch's window does not build")?;
        let leaves: Vec<Vec<Lanes>> = recs.iter().map(|rec| rec.leaves.clone()).collect();
        let (ri, p) = leaves.iter().enumerate().find_map(|(ri, l)| l.iter().position(|x| *x == note.1).map(|p| (ri, p))).ok_or("the note is not made in these records")?;
        let w_root = win.w()?;
        let (index, path) = usdm_agg::span_chain::tail_star_path_record(&leaves, ri, p, &w_root).ok_or("the note's walk does not build")?;
        let rs = usdm_agg::span_chain::tail_root_star(&r, &w_root);
        let tail = usdm_agg::absence_u::Tail::made(rs, note, index, path);
        let w = prove_spend(&self.slots, 0, c, blind, &tail).ok_or("the spend wrapper did not prove")?;
        Ok((w, self.end, now, rs, self.open_epoch()))
    }

    /// ⭐⭐ ONE-POINT LEGS (lane eco, 2026-12-08) — THE SPEND OF `note` STATED AT THIS CARRIER'S OPEN WINDOW, for a payment whose
    /// other leg is a note made in the open epoch. The node reads a payment's two legs only when they state ONE end, window root,
    /// epoch and anchor (`canon_chain::canon_payment_legs`). A held note's own statement ([`Self::spend_note`], B7: `now = end`,
    /// the empty window) and a made note's (a record end of the open epoch, its root) never agree, so an asset payment whose token
    /// note was held and whose fee stamp was minted in the open epoch could not be formed. MEASURED (lap 19f, ui-live-send-asset
    /// on 069c70a8b): "the fee stamp's wrapper names another chain end than the payment's", and no asset payment has ever passed
    /// on real nodes. SOUND: a held tail states `R` with its walk multiplied away (`absence_u::Tail::held`), and the door checks
    /// that `R` is its own window root at the stated `now`, for any record end of the open epoch (`Node::open_window`), while it
    /// scans every record after `end` whatever `now` says; so a held note stated at the open window is checked exactly as at its
    /// end. A note made in the buffer, or a carrier with no open record, is [`Self::spend_note`] itself. PRIVACY: the payment
    /// states `now` already through its made leg; the held leg adds nothing. SCALE: one wrapper, as [`Self::spend_note`].
    /// AI RESISTANT (a): the door verifies the wrapper against its own window, a lying `now` or `R` is refused there.
    pub fn spend_note_open(&self, note: Entry, blind: Lanes, win: &WindowAnchor) -> Result<(Vec<u8>, Lanes, Lanes, Lanes, u64), String> {
        let c = self.carrier.as_ref().ok_or("nothing proven yet: the carrier's first epoch has not closed")?;
        match (0..self.slots.len()).find(|&j| self.slots[j] == note && self.f_end[j]) {
            Some(j) if !self.buffer.is_empty() => {
                let now = self.open_end().ok_or("the open epoch's records do not step")?;
                let r = Self::star(&self.open_root().ok_or("the open epoch's window does not build")?, win)?;
                let w = prove_spend(&self.slots, j, c, blind, &usdm_agg::absence_u::Tail::held(r)).ok_or("the spend wrapper did not prove")?;
                Ok((w, self.end, now, r, self.open_epoch()))
            }
            _ => self.spend_note(note, blind, win),
        }
    }

    /// ONE-POINT LEGS — this carrier as it stood when its open epoch held its first `upto` records (every proven part unchanged):
    /// the point a payment's legs are stated at, so two lists that followed the same records state the same `now` and `R`.
    #[must_use]
    pub fn open_upto(&self, upto: usize) -> Self {
        let mut c = self.clone();
        c.buffer.truncate(upto);
        c
    }

    /// ONE-POINT LEGS — the position in this carrier's open buffer of the record that made the note whose leaf is `leaf`.
    #[must_use]
    pub fn made_at(&self, leaf: &Lanes) -> Option<usize> {
        self.buffer.iter().position(|r| r.leaves.contains(leaf))
    }

    /// ⭐ B4 — the epoch this carrier's end opens: its proven records are whole epochs from the chain's start.
    #[must_use]
    pub fn open_epoch(&self) -> u64 {
        self.next_index / EPOCH as u64
    }

    /// The spend of the note in slot `j` (a carrier-made note): `(wrapper, end, now, R)` as [`Self::spend_note`].
    pub fn spend(&self, j: usize, blind: Lanes) -> Result<(Vec<u8>, Lanes, Lanes, Lanes, u64), String> {
        let note = *self.slots.get(j).ok_or("no such slot")?;
        if !self.f_end.get(j).copied().unwrap_or(false) {
            return Err("this note is not made in the carrier's epoch yet".into());
        }
        self.spend_note(note, blind, &WindowAnchor::default()) // a carrier-made note: the empty window (it is a record's)
    }
}


#[cfg(test)]
mod keeper_tests {
    use super::*;
    use p3_field::PrimeCharacteristicRing;
    use usdm_decider::hiding_decider::Fa4;

    fn lanes(seed: u64) -> Lanes {
        core::array::from_fn(|i| Fa4::from_u64((seed * 8 + i as u64 + 1) % 0x7F00_0000))
    }

    /// ⛔⛔ A-F229 — a PROVEN carrier takes an epoch's closing record at the node's settled bound, so its next spend states the open
    /// epoch the node admits; the measured case (real nodes: next 1131, settled 1129, close_settled 1003, epoch 1 closing at 1023).
    /// CONTROL: the same record of a carrier with no proven claim still waits for `close_settled` (CARRIER-CLOSE-SETTLED), and no
    /// record is ever taken at or past `settled`.
    /// TWO-PARTY-REVIEWED: a pure rule over three numbers the node serves; the second party (the node's door admitting the spend the
    /// carrier then states, beside the wallet that follows) is the real-node check window-cascade, whose payment phase starts inside
    /// the zone after epoch 1's close.
    #[test]
    fn af229_a_proven_carrier_closes_at_settled_and_an_unproven_one_waits_for_the_rewind_reach() {
        let ep = EPOCH as u64;
        let close = 2 * ep - 1; // epoch 1's closing record (1023)
        assert!(carrier_takes(close, 1129, 1003, true), "⛔ A-F229: a proven carrier held epoch 1's close back past the node's settled bound, so every send states a closed epoch");
        assert!(!carrier_takes(close, 1129, 1003, false), "CARRIER-CLOSE-SETTLED: a carrier with no proven claim closed before the rewind reach");
        assert!(carrier_takes(close, 1129, 1024, false), "an unproven carrier closes once the rewind reach is past the close");
        assert!(carrier_takes(close - 1, 1129, 0, false), "an open record waits for settled only");
        for proven in [true, false] {
            assert!(!carrier_takes(close, close, 2000, proven), "no record is taken at the settled bound");
            assert!(!carrier_takes(1200, 1129, 0, proven), "no record is taken past the settled bound");
        }
    }

    /// ⛔ SOLSTICE M6 (lane speed5-b4, 2026-11-23; the 2-node rig: a fold reorg rewound the node's canonical ring under a wallet that
    /// had proven its records, and the note never spent again) — A REORG ACROSS AN EPOCH CLOSE IS UNDONE. A carrier proves epoch 0,
    /// then epoch 1; `rewind_prev` returns it EXACTLY to its state at epoch 0's close (end, next record, proof, bits), a second
    /// rewind with no snapshot is refused (the follower reports it, never follows a dead branch), and the carrier then absorbs a
    /// DIFFERENT epoch 1 (the reorganized one) from that close.
    #[test]
    fn solstice_m6_a_reorg_across_an_epoch_close_is_undone_and_the_carrier_follows_the_new_branch() {
        let mut c = CanonCarrier::starting_at(lanes(7), 0);
        for r in epoch_recs(0, None) {
            c.absorb(r.index, &r).expect("epoch 0 absorbs");
        }
        let at0 = (c.end, c.next_index, c.carrier.clone(), c.f_end.clone());
        for r in epoch_recs(1, None) {
            c.absorb(r.index, &r).expect("epoch 1 absorbs");
        }
        assert_ne!(c.end, at0.0, "CALIBRATION: proving epoch 1 moved the end");
        assert!(c.rewind_prev(), "⛔ the carrier holds no snapshot of its state before its last epoch");
        assert_eq!((c.end, c.next_index, c.carrier.clone(), c.f_end.clone()), at0, "⛔ the rewind did not restore the state at epoch 0's close");
        assert!(!c.rewind_prev(), "⛔ a second rewind with no snapshot was taken: a dead branch would be followed silently");
        // the reorganized epoch 1: other records, the same positions
        let other: Vec<Record> = epoch_recs(1, None)
            .into_iter()
            .map(|mut r| {
                r.leaves = vec![lanes(9_000_000 + r.index)];
                r
            })
            .collect();
        for r in &other {
            c.absorb(r.index, r).expect("the reorganized epoch 1 absorbs from the restored close");
        }
        assert_eq!(c.next_index, 2 * EPOCH as u64, "⛔ the carrier did not follow the new branch to its close");
    }

    /// ⭐⭐ ONE-POINT LEGS PIN (lane eco, 2026-12-08; lap 19f ui-live-send-asset on 069c70a8b: "the fee stamp's wrapper names another
    /// chain end than the payment's") — A PAYMENT'S HELD LEG AND ITS MADE LEG STATE ONE POINT. Two lists follow the same records: list A
    /// holds its note made in epoch 0, list B's note is made in the open epoch 1. RED (the shape that stood): each leg's own statement
    /// (`spend_note`) — A's the empty window at its end, B's its record end and the open root — and they differ, so the node reads no
    /// payment. GREEN: both stated at the open window that holds B's record (`open_upto` + `spend_note_open`) agree on end, now, root
    /// and epoch, and each wrapper verifies at that root; A's wrapper is refused at the empty window it no longer states (R is bound).
    /// TWO-PARTY-REVIEWED: two carriers built independently from one record stream (two wallet lists); the cross-node claim, the node's
    /// door reading the two legs as one payment, is ui-live-send-asset on real nodes.
    #[test]
    fn one_point_legs_a_held_leg_and_a_made_leg_state_one_point_and_each_verifies() {
        use usdm_decider::hiding_decider::Fa4;
        let zero = <Fa4 as p3_field::PrimeCharacteristicRing>::ZERO;
        let (nf_a, leaf_a, nf_b, leaf_b) = (lanes(81), lanes(82), lanes(83), lanes(84));
        let g = lanes(1);
        let mut a = CanonCarrier::starting_at(g, 0);
        a.pending = vec![(nf_a, leaf_a, zero)];
        let mut b = CanonCarrier::starting_at(g, 0);
        b.pending = vec![(nf_b, leaf_b, zero)];
        for r in epoch_recs(0, Some(leaf_a)) {
            a.absorb(r.index, &r).expect("list A follows epoch 0");
            b.absorb(r.index, &r).expect("list B follows the same records");
        }
        let open: Vec<Record> = epoch_recs(1, Some(leaf_b)).into_iter().take(6).collect();
        for r in &open {
            a.absorb(r.index, r).expect("list A follows the open epoch");
            b.absorb(r.index, r).expect("list B follows the open epoch");
        }
        assert!(a.f_end[0], "CALIBRATION: A's note is held (made in epoch 0)");
        assert_eq!((a.end, a.next_index, a.buffer.len()), (b.end, b.next_index, b.buffer.len()), "CALIBRATION: the two lists followed the same records");
        let note_a = a.slots[0];
        let note_b = *b.pending.first().unwrap_or(&(nf_b, leaf_b, zero));
        let at = b.made_at(&leaf_b).expect("CALIBRATION: B's note is made in the open buffer");
        let (blind_a, blind_b) = (lanes(91), lanes(92));
        let lc = |leaf: &Lanes, nf: &Lanes, bl: &Lanes| {
            let x = crate::canon_chain::to_lanes(&usdm_decider::poseidon2_compress::compress(&crate::canon_chain::of_lanes(leaf), &crate::canon_chain::of_lanes(nf)));
            crate::canon_chain::to_lanes(&usdm_decider::poseidon2_compress::compress(&crate::canon_chain::of_lanes(&x), &crate::canon_chain::of_lanes(bl)))
        };
        let win = WindowAnchor::default();
        // RED: each leg's own statement
        let (_, ea, na, ra, _) = a.spend_note(note_a, blind_a, &win).expect("A's held spend proves");
        let (_, eb, nb, rb, _) = b.spend_note(note_b, blind_b, &win).expect("B's made spend proves");
        assert!((ea, na, ra) != (eb, nb, rb), "CALIBRATION (the measured defect): a held leg and a made leg stated alone agree");
        // GREEN: one point, the open window holding B's record
        let (wa, ea, na, ra, pa) = a.open_upto(at + 1).spend_note_open(note_a, blind_a, &win).expect("⛔ A's held leg did not prove at the open window");
        let (wb, eb, nb, rb, pb) = b.open_upto(at + 1).spend_note_open(note_b, blind_b, &win).expect("⛔ B's made leg did not prove at its record");
        assert_eq!((ea, na, ra, pa), (eb, nb, rb, pb), "⛔ ONE-POINT LEGS: the two legs state different points, the node reads no payment");
        assert_ne!(na, ea, "CALIBRATION: the point is an open record end, not the carrier's end");
        let shape = crate::canon_chain::SPEND_SHAPE;
        assert!(usdm_agg::absence_u::verify_spend(&wa, shape, &lc(&leaf_a, &nf_a, &blind_a), &ea, &ra, zero), "⛔ the held leg stated at the open window does not verify");
        assert!(usdm_agg::absence_u::verify_spend(&wb, shape, &lc(&leaf_b, &nf_b, &blind_b), &eb, &rb, zero), "⛔ the made leg does not verify");
        let r0 = CanonCarrier::star(&usdm_agg::span_chain::window_root(&[]).expect("empty root"), &win).expect("r0");
        assert!(!usdm_agg::absence_u::verify_spend(&wa, shape, &lc(&leaf_a, &nf_a, &blind_a), &ea, &r0, zero), "⛔ the held leg's wrapper verified at a root it does not state");
    }

    #[test]
    fn a_follow_page_shares_one_payload_and_independent_cursors() {
        let start = lanes(7);
        let row = Record { index: 0, tags: vec![lanes(3); 256], leaves: vec![lanes(9); 256] };
        let mut lists = vec![CanonCarrier::starting_at(start, 0); 234];
        let before = postcard::to_allocvec(&lists).unwrap();
        CanonCarrier::absorb_checked(&mut lists, 0, &row, start).unwrap();
        let mut work = lists.clone();
        let copies = lists.iter().chain(&work).map(|c| c.buffer[0].tags.as_ptr()).collect::<std::collections::HashSet<_>>();
        assert_eq!(copies.len(), 1);
        assert_eq!(postcard::to_allocvec(&lists).unwrap(), before);
        work[0].buffer.clear();
        assert_eq!(lists[0].expects(), 1);
        assert_eq!(work[1].expects(), 1);
        assert_eq!(work[0].expects(), 0);
        assert!(CanonCarrier::absorb_checked(&mut lists, 2, &row, start).is_err());
    }

    #[test]
    fn prepared_record_survives_extension_but_not_a_replaced_span() {
        let mut c = CanonCarrier::starting_at(lanes(7), 0);
        c.buffer = epoch_recs(0, None).into_iter().take(16).map(Arc::new).collect();
        let now = c.open_end().unwrap();
        assert!(c.contains_open_point(c.end, now));
        c.buffer.push(Arc::new(Record { index: 16, leaves: vec![lanes(9)], tags: vec![lanes(10)] }));
        assert!(c.contains_open_point(c.end, now));
        Arc::make_mut(&mut c.buffer[15]).leaves[0] = lanes(33);
        assert!(!c.contains_open_point(c.end, now));
        assert!(c.contains_open_point(c.end, c.end));
        assert!(!c.contains_open_point(lanes(99), now));
        c.buffer.truncate(15);
        assert!(!c.contains_open_point(c.end, now));
    }

    fn epoch_recs(e: u64, made: Option<Lanes>) -> Vec<Record> {
        (0..EPOCH as u64)
            .map(|j| {
                let i = e * EPOCH as u64 + j;
                let mut leaves = vec![lanes(2_000_000 + i)];
                if j == 3 {
                    if let Some(l) = made {
                        leaves.push(l);
                    }
                }
                Record { index: i, tags: vec![lanes(3_000_000 + i)], leaves }
            })
            .collect()
    }

    #[test]
    fn a_shared_close_requires_identical_records_and_start() {
        let start = lanes(7);
        let records: Vec<_> = epoch_recs(0, None).into_iter().map(Arc::new).collect();
        let mut slot = None;
        let closed = EpochClose::for_records(&mut slot, start, records.clone()).expect("aligned epoch");
        assert!(closed.matches(&start, &records));
        assert!(!closed.matches(&lanes(8), &records));
        for field in 0..3 {
            let mut other = records.clone();
            match field {
                0 => Arc::make_mut(&mut other[3]).tags[0] = lanes(123),
                1 => Arc::make_mut(&mut other[3]).leaves[0] = lanes(456),
                _ => Arc::make_mut(&mut other[3]).index += 1,
            }
            assert!(!closed.matches(&start, &other));
        }
        let mut lists = vec![CanonCarrier::starting_at(start, 0); 2];
        for r in &records {
            CanonCarrier::absorb_checked(&mut lists, r.index, r, closed.end).expect("matching history");
        }
        assert!(lists.iter().all(|c| c.end == closed.end && c.next_index == EPOCH as u64 && c.carrier.is_some()));
        for c in &mut lists {
            assert!(c.rewind_prev());
        }
        let (last, earlier) = records.split_last().expect("nonempty epoch");
        for r in earlier {
            CanonCarrier::absorb_checked(&mut lists, r.index, r, closed.end).expect("open epoch");
        }
        Arc::make_mut(&mut lists[1].buffer[3]).leaves[0] = lanes(456);
        assert!(CanonCarrier::absorb_checked(&mut lists, last.index, last, closed.end).is_err());
    }

    /// ⭐⭐ U1e-i (d)(i) PIN — A KEEPER STEPS A NOTE EPOCH AFTER EPOCH FROM ONE ANCHOR: the wallet enrols once; the keeper proves
    /// epochs 1-3, the wallet rejoins; the keeper proves 4-6 on the same running proof, and the wallet rejoins AGAIN from the same
    /// anchor (no re-enrolment) to the keeper's end, where its note spends.
    /// TWO-PARTY-REVIEWED: the keeper (`keeper_of`, `absorb_epochs`, the node's side) and the wallet (`enrol_here`, `rejoin`) are two
    /// carriers built independently from the same records; the pin asserts the wallet's merged end is the keeper's and the note spends.
    #[test]
    fn u1ei_a_keeper_steps_a_note_twice_from_one_anchor() {
        let (nf, leaf) = (lanes(51), lanes(52));
        let g = lanes(1);
        let mut w = CanonCarrier::starting_at(g, 0);
        w.pending = vec![(nf, leaf, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO)];
        for r in epoch_recs(0, Some(leaf)) {
            w.absorb(r.index, &r).expect("the wallet follows epoch 0");
        }
        w.enrol_here([9u8; 32]).expect("enrols at the close");
        let mut k = CanonCarrier::keeper_of(nf, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO, w.end, w.next_index);
        let mut start = w.end;
        let epochs = |from: u64, to: u64, start: &mut Lanes| -> Vec<usdm_agg::epoch_chain::EpochRec> {
            (from..=to)
                .map(|e| {
                    let ep = usdm_agg::epoch_chain::epoch_rec(start, &epoch_recs(e, None)).expect("reads");
                    *start = usdm_agg::epoch_chain::step_g(start, &ep).expect("closes");
                    ep.without_leaves().expect("W")
                })
                .collect()
        };
        assert!(!k.absorb_epochs(&epochs(1, 3, &mut start)).expect("the keeper proves 1-3"), "not spent");
        w.rejoin(&k.carrier.clone().expect("a keeper proof"), k.end, k.next_index).expect("the first rejoin");
        assert!(w.anchor.is_some(), "⛔ the anchor left with the first rejoin");
        assert!(!k.absorb_epochs(&epochs(4, 6, &mut start)).expect("the keeper proves 4-6"), "not spent");
        w.rejoin(&k.carrier.clone().expect("a keeper proof"), k.end, k.next_index).expect("⛔ the second rejoin from the same anchor");
        assert_eq!((w.end, w.next_index), (start, 7 * EPOCH as u64), "⛔ the wallet does not stand at the keeper's second end");
        let (wrapper, end, _now, _r, epoch) = w.spend(0, lanes(71)).expect("⛔ the note does not spend after two keeper steps");
        assert!(!wrapper.is_empty() && end == start && epoch == 7, "⛔ the spend after two keeper steps is not at the keeper's end");
    }

    /// ⭐ B4b PIN (A-F120) — A WALLET AWAY BEYOND THE WINDOW REJOINS FROM ITS KEEPER: the wallet proves its note made in epoch 0
    /// and enrols; a keeper over `(nf, keeper_leaf())` proves epochs 1-3 in one leaf; the wallet rejoins (relabel + merge onto
    /// its anchor) and its note spends at the keeper's end. A keeper's proof from another start is refused; a keeper whose
    /// epochs carry the note's tag drops it (spent).
    #[test]
    fn b4b_k_a_wallet_rejoins_from_its_keeper_after_three_epochs_away() {
        let (nf, leaf) = (lanes(41), lanes(42));
        let g = lanes(1);
        let mut w = CanonCarrier::starting_at(g, 0);
        w.pending = vec![(nf, leaf, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO)];
        for r in epoch_recs(0, Some(leaf)) {
            w.absorb(r.index, &r).expect("the wallet follows epoch 0");
        }
        assert!(w.f_end[0], "CALIBRATION: the note is made in epoch 0");
        w.enrol_here([7u8; 32]).expect("enrols at the close");
        let mut k = CanonCarrier::keeper_of(nf, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO, w.end, w.next_index);
        let mut start = w.end;
        let mut eps = Vec::new();
        for e in 1..=3 {
            let rs = epoch_recs(e, None);
            let ep = usdm_agg::epoch_chain::epoch_rec(&start, &rs).expect("reads");
            start = usdm_agg::epoch_chain::step_g(&start, &ep).expect("closes");
            eps.push(ep.without_leaves().expect("W"));
        }
        assert!(!k.absorb_epochs(&eps).expect("the keeper proves three epochs"), "not spent");
        let kp = k.carrier.clone().expect("a keeper proof");
        // a keeper proven from ANOTHER start (not this wallet's anchor end) does not merge onto the anchor
        let mut kb = CanonCarrier::keeper_of(nf, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO, lanes(9), w.next_index);
        assert!(!kb.absorb_epochs(&eps).expect("a keeper from another start proves its own statement"), "not spent");
        let kbp = kb.carrier.clone().expect("a keeper proof");
        assert!(w.clone().rejoin(&kbp, kb.end, kb.next_index).is_err(), "⛔ a keeper's proof joined an anchor it does not start at");
        w.rejoin(&kp, k.end, k.next_index).expect("the wallet rejoins");
        assert_eq!((w.end, w.next_index), (start, 4 * EPOCH as u64), "the wallet stands at the keeper's end");
        let (wr, end, _, r, _) = w.spend(0, lanes(61)).expect("the note spends after three epochs away");
        let lc = crate::canon_chain::to_lanes(&usdm_decider::poseidon2_compress::compress(&crate::canon_chain::of_lanes(&leaf), &crate::canon_chain::of_lanes(&nf)));
        let lc = crate::canon_chain::to_lanes(&usdm_decider::poseidon2_compress::compress(&crate::canon_chain::of_lanes(&lc), &crate::canon_chain::of_lanes(&lanes(61))));
        assert!(usdm_agg::absence_u::verify_spend(&wr, crate::canon_chain::SPEND_SHAPE, &lc, &end, &r, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO), "⛔ the rejoined note's spend is refused");
        let mut spent = eps.clone();
        spent[1].tags.push(usdm_agg::absence_ssa::bucketed_lanes(&usdm_agg::epoch_tag::tag_lanes(&nf, 2), <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO));
        // the spent check comes before any proof, so any keeper of the note at that epoch drops it
        assert_eq!(CanonCarrier::keeper_of(nf, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO, g, EPOCH as u64).absorb_epochs(&spent).ok(), Some(true), "⛔ a keeper proved a spent note");
    }

    /// ⛔ AN UNDO NEVER FORGETS A NOTE (lane livewedge, 2026-11-26). A note registered AFTER the carrier's last saved states
    /// (pending: its making record has not come yet) must still stand pending after the carrier undoes every one of those
    /// closes, so the send that registered it waits for its span instead of being refused "in no carrier list". RED before the
    /// fix: `rewind_prev` restored the saved pending list, which predates the registration (testnet gate 20261126-030735).
    /// TWO-PARTY-REVIEWED: one wallet's local bookkeeping rule (what an undo keeps of its own registrations); the two-party side,
    /// a node's reorg seen by a real wallet on another process, is the gate's `pay` / `change` checks on two real nodes.
    #[test]
    fn an_undo_across_an_epoch_close_keeps_every_note_registered_after_the_saved_state() {
        // ported to the Solstice carrier (one snapshot, epochs) from main's span test of the same rule (ef2c3f42)
        let mut c = CanonCarrier::starting_at(lanes(7), 0);
        for r in epoch_recs(0, None) {
            c.absorb(r.index, &r).expect("epoch 0 absorbs");
        }
        let note: Entry = (lanes(4_242_424), lanes(4_343_434), Fa4::from_u64(0));
        assert!((0..c.slots.len()).all(|j| empty_entry(j as u64) != note), "CALIBRATION: the note is no empty slot's entry");
        c.pending.push(note); // `register`, after the state the snapshot will hold
        for r in epoch_recs(1, None) {
            c.absorb(r.index, &r).expect("epoch 1 absorbs");
        }
        assert!(c.pending.contains(&note), "CALIBRATION: no record makes the note, so it waits");
        assert!(c.rewind_prev(), "CALIBRATION: the last epoch close undoes");
        assert!(c.pending.contains(&note), "⛔ the undo forgot a registered note: its send is refused as never registered");
        assert_eq!(c.pending.iter().filter(|e| **e == note).count(), 1, "⛔ the undo registered the note twice");
    }
}
