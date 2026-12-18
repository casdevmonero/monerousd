// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐⭐ §BR-15 (spec §18.9) — THE CUSTODIAN'S DeFi LANE: how a custody node runs its half of every batch with the others over
//! the gossip mesh, end to end, with no coordinator.
//!
//! **What it holds** (`defi-custody-<port>.bin` beside the custody book, through the custody keystore — sealed at rest): its
//! own pool shares (from the genesis launch, then from each settlement the chain applied), the sealed share of each order of
//! the open batch AS THE BLOCK CARRIED IT (captured at the instant the order applied — AGENTS.md §6), and the state its own
//! run left it pending until the chain applies the settlement.
//!
//! **A batch, per custodian** (`tick`):
//! 1. the batch closes (the fold's blue score passes its window) → the HANDSHAKE: to every other custodian an ML-KEM
//!    encapsulation to its custody key (`DefiMpcMsg::Hello`). The pair key of custodians i, j is `H(ss_i→j, ss_j→i)`: only the
//!    holders of BOTH decapsulation keys can compute it (a KEM-based authenticated key exchange, KEMTLS's shape, borrowed) —
//!    a node gossiping in a custodian's name holds neither and its messages fail their tag. Every distinct handshake a peer is
//!    named in yields a CANDIDATE key; the key is fixed only by the peer's `Confirm` (a tag under it, which needs both secrets)
//!    — so a forger racing a custodian's handshake neither reads a message nor locks the real peer out.
//! 2. every order's share is opened with the custodian's own key and the order's epoch key (the epoch secret the payout lane
//!    released), and its engine (`defi_mpc_net::Party`) runs `defi_custody::run_party` on its own thread; each message the
//!    engine sends rides one `DefiMpcMsg::Data` to its recipient, encrypted and tagged under the pair key, numbered so a
//!    re-ordered or repeated gossip copy is placed or dropped exactly.
//! 3. the run ends → its part (`DefiMpcMsg::Part`, tagged per recipient) to every custodian; whoever holds all n parts
//!    publishes the settlement (every custodian builds the same bytes: one transaction id, the mempool keeps one).
//! 4. the chain applies the settlement → the pending state becomes the custodian's state (only if the chain's pool commitment
//!    for it is the run's).
//!
//! **A failed run moves no value**: a custodian offline past the batch's expiry (the engine waits until the lane drops the run), a
//! malformed order — the batch expires and every order refunds; the next batch runs fresh.
//!
//! §9.6 (the lane's ingress is a gossip message, not a chain object): (1) PoW — none: it moves nothing on its own; the
//! settlement it produces enters by the DefiSettle door; (2) authenticity — each Data and Part entry is tagged under the
//! pair key; a Hello is a public encapsulation; (3) value — none; the verdict decides; (4) replay — sequence numbers per
//! (batch, sender), a batch's run state cleared when the batch closes; (5) bounded — one run at a time, entries for the open
//! batch only, one Hello per peer; (6) parity with `EpochRelease` (the other custodian gossip): sealed per recipient.
//!
//! ROOT-LAYER: the custodian's own process is where its half of the batch is PRODUCED (it alone holds its shares and keys);
//! the chain decides the result at the DefiSettle door. A file that does not open reads as an empty custody file: the
//! custodian recaptures its launch shares and sits out any batch whose pool commitment its state does not open (refunds).
//! MEASURED: `br15_four_custodian_lanes_settle_a_batch_over_gossip_and_a_forger_is_ignored` (this file) — four lanes, each
//! its own engine thread, every message through `on_msg`; the settlement every lane builds passes the verdict.
//! MUST-STAY-GREEN: every `br15_*` pin of `defi_custody`, `defi_mpc_net` and `defi_acceptance_tests`.
//!
//! BORROWED: KEMTLS's KEM-only authentication; the custody lanes' gossip-and-tick shape (`btc_payout`); Tendermint's "every
//! honest node can publish the agreed result".
//! DIGITAL-CASH-PRIVACY-REVIEWED: on the wire only the batch number, sender index, sequence number and ciphertexts; no amount,
//! order, share or owner is readable by a relaying node.
//! TWO-PARTY-REVIEWED: the pin runs four custodian lanes, each with its own keys and its own engine thread, plus a forger.

use crate::defi_batch::{self as db, CustodianPart, DefiBook, DefiSettleTx, Word};
use crate::defi_clear::F255;
use usdm_decider::br15_audit as ba;
use usdm_decider::hiding_decider::Fa4;
use crate::defi_custody::{self as dcu, CustodianState, OrderShare};
use crate::defi_mpc_net::{Comm, Party};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, Sender};

/// One slice of a custodian's engine's wait for a peer's message: it waits slice after slice until the message comes or the
/// lane drops the run (its batch settled or expired) — `LaneComm::recv`.
pub const PEER_WAIT_MS: u64 = 60_000;
/// How often a custodian re-sends its handshake while it waits for the others' (a peer that restarted, or missed it).
pub const HELLO_RESEND_MS: u64 = 5_000;
/// ⛔ A-F313: the pool states a custodian keeps as undo (`CustodyFile::follow_book`): as many settlements as a fold reorg can take
/// back — [`crate::dag::MERGEABLE_DEPTH`] fold steps over at least [`db::BATCH_STEPS`] steps a batch — plus the one it may re-fold.
/// SCALE: a constant (13 states of one custodian of one pair), whatever the height, users or bonded nodes.
const UNDO_KEEP: usize = (crate::dag::MERGEABLE_DEPTH / db::BATCH_STEPS) as usize + 1;

/// ⛔ A-F313: the custodian's undo ring's sibling file, beside its custody file (`defi-custody-<port>-<pair>.bin` → `….undo`).
fn undo_path(custody: &std::path::Path) -> std::path::PathBuf {
    custody.with_extension("undo")
}
/// ⭐ A-F312: the door name the EarnEpoch lane says its wait under (`refusal_said::once`).
const EPOCH_WAIT: &str = "the EarnEpoch raise waits";
const TAG: usize = 16;
/// The candidate keys kept per peer (a forger's handshakes beyond this are dropped; the peer's own re-sent handshake is a
/// candidate already, so the real key survives any flood that arrives after it).
pub const MAX_CANDIDATES: usize = 8;
/// The longest a re-send waits after backing off (RFC 6298 §2.5: a maximum, if any, is at least 60 s). The batch's own expiry
/// still bounds the run.
pub const RTO_MAX_MS: u64 = 240_000;

/// ⭐ THE RE-SEND TIMER, BORROWED WHOLE FROM TCP (RFC 6298, Jacobson/Karels): the wait before a re-send is the measured
/// round trip plus four times its variation, never a fixed guess. MEASURED 2026-11-08 (real nodes, the DeFi rig): a round
/// trip through the shared cell queue took ~100 s (queue depth median 762 cells at 16 cells/s), while the fixed 5 s first
/// wait re-sent every engine message about four times before its first copy left this node; those copies were 47,271 of
/// the ~68,600 cells queued in the run, which is what made the queue that deep. Karn's rule: a re-sent message gives no
/// sample (its acknowledgement could answer either copy).
#[derive(Clone, Copy, Debug)]
struct Rto {
    srtt_ms: Option<u64>,
    rttvar_ms: u64,
    rto_ms: u64,
}

impl Rto {
    fn new() -> Self {
        Rto { srtt_ms: None, rttvar_ms: 0, rto_ms: HELLO_RESEND_MS }
    }
    /// One round-trip sample (RFC 6298 §2.2–2.3; G is the lane's tick, under the floor).
    fn sample(&mut self, r: u64) {
        match self.srtt_ms {
            None => {
                self.srtt_ms = Some(r);
                self.rttvar_ms = r / 2;
            }
            Some(srtt) => {
                self.rttvar_ms = (3 * self.rttvar_ms + srtt.abs_diff(r)) / 4;
                self.srtt_ms = Some((7 * srtt + r) / 8);
            }
        }
        self.collapse();
    }
    /// The timer from the estimate again (§5.7: after a backoff, a new acknowledgement recomputes it).
    fn collapse(&mut self) {
        if let Some(srtt) = self.srtt_ms {
            self.rto_ms = (srtt + 4 * self.rttvar_ms).clamp(HELLO_RESEND_MS, RTO_MAX_MS);
        }
    }
    /// A timeout: the wait doubles (§5.5).
    fn backoff(&mut self) {
        self.rto_ms = self.rto_ms.saturating_mul(2).min(RTO_MAX_MS);
    }
}

/// What a block taught this node about the DeFi batch (drained by the lane every tick).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DefiEvent {
    /// an order applied to the open batch at `index`: its epoch, epoch ciphertext and every custodian's sealed share
    Order { batch: u64, index: u32, epoch: u64, epoch_ct: Vec<u8>, sealed: Vec<Vec<u8>> },
    /// the batch closed on the chain (settled or expired)
    Closed { batch: u64 },
    /// an old custodian's handover dealing applied (spec §18.11): every new custodian's sealed sub-share
    HandoverDeal { batch: u64, from: u32, sealed: Vec<Vec<u8>> },
}

/// What a slot in a custodian's intake can still become: carried in a batch's slots, or dropped — and which dead branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SlotFate {
    Carried,
    /// its nullifier is already spent on this node's chain
    NullifierSpent,
    /// its member leg is refused at the fold door (its anchor left this node's ring and epoch anchors, or it speaks for another object)
    LegRefused,
    /// dead by a host that does not tell the two apart
    Dead,
}

/// The lane's view of its node (the node, or a test's stand-in): the book, the fold's blue score, the events, the door.
/// ⭐ A-F114 — what a cover's wrapper is proven over under the constant chain: the end of the record before a span of the
/// window, that span's first index, and its `SPAN` records' tags and leaves (`canon_chain::CanonRecent`), handed to the
/// slot builder's thread (it reads no node). ⛔ DEFI-COVER-WINDOW (2026-12-08): after the closed epoch it carries the open epoch's
/// settled records (at most EPOCH − 1, never a second close); a cover's leaf is any output of the whole window
/// (`defi_custody::cover_leaf_of`). AFTER A YEAR: nothing is kept here (one transient copy of ring records per batch build); the
/// window is read again from the ring each batch. SCALE: at most 2 × EPOCH − 1 records a read, whatever the height.
#[derive(Clone, Debug)]
pub struct CanonCoverWindow {
    pub start_end: crate::spend_frontier::Digest4,
    pub start_index: u64,
    pub recs: Vec<(Vec<[u8; 32]>, Vec<crate::spend_frontier::Digest4>)>,
}

impl CanonCoverWindow {
    /// ⭐ B4 — the epoch a carrier over this window opens (its records are whole epochs from the chain's start), the one every
    /// cover leg proven over it states.
    #[must_use]
    pub fn open_epoch(&self) -> u64 {
        (self.start_index + self.recs.len() as u64) / crate::canon_carrier_core::EPOCH as u64
    }
}

pub trait DefiHost {
    /// ⭐ A-F114 — under the constant chain, the window span a cover's wrapper is proven over (`None`: not enough records yet,
    /// or before the upgrade)
    fn canon_cover_window(&self) -> Option<CanonCoverWindow> {
        self.canon_cover_window_at(None)
    }
    /// ⭐ A-F114 — the window span that CLOSES a global span (aligned, `(index + 1) % SPAN == 0`) at chain end `end`, or the
    /// newest such span (`None`)
    fn canon_cover_window_at(&self, _end: Option<crate::spend_frontier::Digest4>) -> Option<CanonCoverWindow> {
        None
    }
    /// ⭐ A-F114 — the chain end of the wrapper a slot's holder relayed for nullifier `nf` (`None`: none held)
    fn slot_wrapper_end(&self, _nf: [u64; 8]) -> Option<crate::spend_frontier::Digest4> {
        None
    }
    /// ⛔ A-F292 — the wrapper bytes a slot's holder relayed for nullifier `nf`, as held now (`None`: none held): what the
    /// batch's builder captures at selection and holds again before the publication
    fn slot_wrapper(&self, _nf: [u64; 8]) -> Option<Vec<u8>> {
        None
    }
    /// ⭐ A-F114 — keep the wrappers the slot builder proved (its covers'), by nullifier, for the slots' publication
    fn hold_wrappers(&mut self, _ws: Vec<([u8; 32], Vec<u8>)>) {}
    fn book(&self) -> DefiBook;
    fn score(&self) -> u64;
    /// The chain clock at this node's tip (`Node::chain_time_ms`): what a batch's settlement window counts on.
    fn chain_ms(&self) -> u64;
    fn drain_defi_events(&mut self) -> Vec<DefiEvent>;
    /// the epoch key pair this custodian holds for `epoch` (released, not yet erased)
    fn epoch_keys(&self, epoch: u64) -> Option<(crate::epoch_key::EpochPublicKey, crate::epoch_key::EpochSecretKey)>;
    fn publish_settle(&mut self, t: &DefiSettleTx) -> bool;
    /// the bonded custody set's keys, in the canonical order a handover's new roster must name (spec §18.11)
    fn bonded_custody(&self) -> Vec<Vec<u8>>;
    fn publish_handover(&mut self, t: &crate::defi_handover::DefiHandoverTx) -> bool;
    /// ⭐ spec §18.12 — the slots this node's wallet handed it since the last tick (`(claim, bytes)`)
    fn drain_intake(&mut self) -> Vec<(bool, Vec<u8>)>;
    /// the epoch an order seals to now and its released public key (the one a buyer's wallet reads from `/defi_book`)
    fn seal_epoch(&self) -> Option<(u64, crate::epoch_key::EpochPublicKey)>;
    /// A-F26: the newest epoch anchor `(ordinal, root, frontier)`. `None` when no anchor has folded since start.
    fn epoch_anchor_info(&self) -> Option<(u64, crate::spend_frontier::Digest4, crate::spend_frontier::PoseidonSpendFrontier)>;
    /// `k` leaves this node holds, each with its gathered member book at the batch's epoch anchor (A-F26: every cover
    /// is proven at the same anchor as every real slot, so no partition by anchor tells them apart).
    fn cover_books(&self, k: usize, anchor_ordinal: u64, anchor_root: crate::spend_frontier::Digest4, anchor_frontier: &crate::spend_frontier::PoseidonSpendFrontier) -> Vec<([u8; 32], crate::member_witness::MemberWitnessBook)>;
    /// whether a slot's member leg holds HERE and its nullifier is unspent (a slot that would sink the batch's slots is left out).
    /// ⭐ B4: `tag_epoch` is the epoch the slot's own proof binds its tag to; a wrapper of another epoch is refused here, so a
    /// slot whose two epochs disagree never rides a batch (it would lose the whole part at the fold)
    fn slot_live(&self, carrier: &[u8], tuple: &[u8], leaf_commit: [u64; 8], nf: [u64; 8], tag_epoch: u64) -> bool;
    /// whether a slot can never be carried: its nullifier spent or its leg refused. A leg still pending here only waits, so it is never dropped for that (its holder asks again next batch).
    fn slot_dead(&self, carrier: &[u8], tuple: &[u8], leaf_commit: [u64; 8], nf: [u64; 8], tag_epoch: u64) -> bool {
        !self.slot_live(carrier, tuple, leaf_commit, nf, tag_epoch)
    }
    /// a slot's fate in this custodian's intake — the branch, so a drop names its cause; never the slot itself
    fn slot_fate(&self, carrier: &[u8], tuple: &[u8], leaf_commit: [u64; 8], nf: [u64; 8], tag_epoch: u64) -> SlotFate {
        if self.slot_dead(carrier, tuple, leaf_commit, nf, tag_epoch) {
            SlotFate::Dead
        } else {
            SlotFate::Carried
        }
    }
    /// pool one part of a batch's slots ([`SlotsPooled`]: taken, refused for a stale or missing wrapper, or refused otherwise)
    fn publish_slots(&mut self, t: &db::DefiSlotsTx) -> SlotsPooled;
    /// publish the expiry of a batch past its settlement window; `false` when it could not be pooled
    fn publish_expire(&mut self, _t: &db::DefiExpireTx) -> bool {
        false
    }
    /// ⭐ Earn step 3 — every pair's book (pair order), what an EarnEpoch spans; a host with one pool returns its one book
    fn books(&self) -> Vec<DefiBook> {
        vec![self.book()]
    }
    /// ⭐ Earn step 3 — publish an EarnEpoch chunk; `false` when it could not be pooled
    fn publish_epoch(&mut self, _t: &db::DefiEarnEpochTx) -> bool {
        false
    }
}

/// ⭐ The node as a lane host: its book and blue score, its fold's DeFi events, the payout lane's released epoch keys, the
/// DefiSettle door.
pub struct NodeHost<'a> {
    pub pair: u8,
    pub node: &'a mut crate::node::Node,
    pub payout: &'a crate::btc_payout::PayoutLane,
}

impl NodeHost<'_> {
    /// ⭐ A-F114 — is a slot's nullifier spent, as THIS node can say before carrying it? Under the network upgrade no node
    /// holds the spent set, so the custody intake reads the canonical chain's recent window (a spend inside it). A spend older
    /// than the window is refused at the fold by the slot's own wrapper, the authority as everywhere; this is a courtesy that
    /// keeps a dead slot out of the batch early. Before the upgrade it is the spent set, as it was.
    fn slot_spent(&self, nf: [u64; 8]) -> bool {
        let tag = crate::spend_frontier::leaf_to_cm_bytes(nf);
        if crate::params::canon_live() {
            self.node.canon_recent.holds(&tag)
        } else {
            self.node.is_nullifier_spent(&crate::hash::Hash32(tag))
        }
    }
}

impl DefiHost for NodeHost<'_> {
    fn chain_ms(&self) -> u64 {
        self.node.chain_time_ms()
    }
    fn book(&self) -> DefiBook {
        self.node.peg().defi_book_of(self.pair).cloned().unwrap_or_default()
    }
    fn score(&self) -> u64 {
        self.node.selected_tip_blue_score().unwrap_or(0)
    }
    fn drain_defi_events(&mut self) -> Vec<DefiEvent> {
        self.node.drain_defi_events(self.pair)
    }
    fn epoch_keys(&self, epoch: u64) -> Option<(crate::epoch_key::EpochPublicKey, crate::epoch_key::EpochSecretKey)> {
        self.payout.epoch_secret(epoch)
    }
    fn publish_settle(&mut self, t: &DefiSettleTx) -> bool {
        pooled(self.node.publish_defi_settle(t), "a DeFi batch's settlement is refused by this node's pool")
    }
    fn bonded_custody(&self) -> Vec<Vec<u8>> {
        crate::defi_handover::canonical_roster(&self.node.validators().bonded_custodian_eks())
    }
    fn publish_handover(&mut self, t: &crate::defi_handover::DefiHandoverTx) -> bool {
        pooled(self.node.publish_defi_handover(t), "a DeFi pool's custody handover is refused by this node's pool")
    }
    fn drain_intake(&mut self) -> Vec<(bool, Vec<u8>)> {
        self.node.drain_defi_intake(self.pair)
    }
    fn seal_epoch(&self) -> Option<(u64, crate::epoch_key::EpochPublicKey)> {
        let ek = self.node.peg().epoch_keys();
        ek.release_epoch().and_then(|e| ek.release_key(e).map(|pk| (e, pk.clone())))
    }
    fn epoch_anchor_info(&self) -> Option<(u64, crate::spend_frontier::Digest4, crate::spend_frontier::PoseidonSpendFrontier)> {
        self.node.epoch_anchor_info().map(|(o, r, f)| (o, r, f.clone()))
    }
    fn cover_books(&self, k: usize, anchor_ordinal: u64, anchor_root: crate::spend_frontier::Digest4, anchor_frontier: &crate::spend_frontier::PoseidonSpendFrontier) -> Vec<([u8; 32], crate::member_witness::MemberWitnessBook)> {
        // A-F26: every cover is proven at the batch's epoch anchor, the same anchor every real slot names
        let mut held: Vec<[u8; 32]> = self.node.held_note_cms().into_iter().collect();
        held.sort_unstable();
        let mut start = [0u8; 8];
        if let Some(e) = dcu::custody_entropy() {
            start.copy_from_slice(&e[..8]);
        }
        let from = (u64::from_le_bytes(start) as usize) % held.len().max(1);
        let mut out = Vec::with_capacity(k);
        for cm in held.iter().cycle().skip(from).take(held.len().min(4 * k)) {
            if out.len() == k {
                break;
            }
            if let Ok(book) = self.node.member_book_for_note_at_epoch_anchor(cm, anchor_ordinal, anchor_root, anchor_frontier) {
                out.push((*cm, book));
            }
        }
        out
    }
    fn canon_cover_window_at(&self, end: Option<crate::spend_frontier::Digest4>) -> Option<CanonCoverWindow> {
        if !crate::canon_chain::canon_live() {
            return None;
        }
        // B1: a carrier's ends fall on EPOCH boundaries (its leaf proves one whole epoch), so the cover window aligns to them
        let span = crate::canon_carrier_core::EPOCH;
        let oldest = self.node.canon_recent.oldest()?;
        let all = self.node.canon_recent.range(oldest, crate::canon_chain::CANON_RECENT_RECORDS);
        // a record that closes a global span, with a whole span and its predecessor in the window: the named end, or the newest
        // its predecessor's end: the record before it in the window, or the chain's genesis value for the span at record 0
        // (FOUND by the real-order pin: a note funded in the chain's first span had no window record before it)
        let before = |first: usize| -> Option<crate::spend_frontier::Digest4> {
            if first > 0 {
                Some(all[first - 1].1)
            } else {
                (all[0].0 == 0).then(crate::canon_chain::genesis)
            }
        };
        let closes = |j: usize| (all[j].0 + 1) % span as u64 == 0 && j + 1 >= span && before(j + 1 - span).is_some();
        let j = (0..all.len()).rev().find(|&j| closes(j) && end.is_none_or(|e| all[j].1 == e))?;
        let first = j + 1 - span;
        // ⛔ DEFI-COVER-WINDOW (lane eco, 2026-12-08): and the open epoch's SETTLED records after that close (index below
        // `canon_settled_next`, at most EPOCH − 1, so the window never closes a second epoch: one end a batch, A-F26). A real
        // order's note is made in those records (B1b, the made tail), so a cover drawn from them states the shape real orders state;
        // a closed epoch that carried no output (a quiet chain, a rig's fixture epoch) no longer leaves the batch with no cover.
        let settled = self.node.canon_settled_next();
        let tail = all[j + 1..].iter().take(span - 1).take_while(|(i, ..)| *i < settled);
        Some(CanonCoverWindow {
            start_end: before(first)?,
            start_index: all[first].0,
            recs: all[first..=j].iter().chain(tail).map(|(_, _, t, l, _)| (t.as_ref().clone(), l.as_ref().clone())).collect(),
        })
    }
    fn slot_wrapper_end(&self, nf: [u64; 8]) -> Option<crate::spend_frontier::Digest4> {
        let k = crate::spend_frontier::leaf_to_cm_bytes(nf);
        let (_, held) = self.node.canon_held_wrappers.iter().find(|(x, _)| *x == k)?;
        let ws: Vec<crate::nf_sparse::CanonAbsence> = postcard::from_bytes(held).ok()?;
        ws.first().map(|w| w.end)
    }
    fn slot_wrapper(&self, nf: [u64; 8]) -> Option<Vec<u8>> {
        let k = crate::spend_frontier::leaf_to_cm_bytes(nf);
        self.node.canon_held_wrappers.iter().find(|(x, _)| *x == k).map(|(_, w)| w.clone())
    }
    fn hold_wrappers(&mut self, ws: Vec<([u8; 32], Vec<u8>)>) {
        for (nf, w) in ws {
            self.node.canon_hold_wrappers(nf, w);
        }
    }
    fn slot_live(&self, carrier: &[u8], tuple: &[u8], leaf_commit: [u64; 8], nf: [u64; 8], tag_epoch: u64) -> bool {
        // ⭐ A-F114: under the constant chain a slot's leg is its relayed wrapper, judged by the canonical door
        if crate::canon_chain::canon_live() {
            return carrier.is_empty()
                && tuple.is_empty()
                && self.node.canon_slot_state(&crate::spend_frontier::leaf_to_cm_bytes(nf), &leaf_commit, tag_epoch) == crate::canon_chain::CanonSlot::Live;
        }
        !self.slot_spent(nf) && self.node.defi_member_leg(carrier, tuple, leaf_commit, nf)
    }
    fn slot_dead(&self, carrier: &[u8], tuple: &[u8], leaf_commit: [u64; 8], nf: [u64; 8], tag_epoch: u64) -> bool {
        if crate::canon_chain::canon_live() {
            // a member leg under the constant chain is one encoding too many: it can never be carried
            return !carrier.is_empty()
                || !tuple.is_empty()
                || matches!(
                    self.node.canon_slot_state(&crate::spend_frontier::leaf_to_cm_bytes(nf), &leaf_commit, tag_epoch),
                    crate::canon_chain::CanonSlot::Spent | crate::canon_chain::CanonSlot::Refused
                );
        }
        self.slot_spent(nf) || self.node.defi_member_leg_refused(carrier, tuple, leaf_commit, nf)
    }
    fn slot_fate(&self, carrier: &[u8], tuple: &[u8], leaf_commit: [u64; 8], nf: [u64; 8], tag_epoch: u64) -> SlotFate {
        if crate::canon_chain::canon_live() {
            return match self.node.canon_slot_state(&crate::spend_frontier::leaf_to_cm_bytes(nf), &leaf_commit, tag_epoch) {
                crate::canon_chain::CanonSlot::Spent => SlotFate::NullifierSpent,
                crate::canon_chain::CanonSlot::Refused => SlotFate::LegRefused,
                _ if !carrier.is_empty() || !tuple.is_empty() => SlotFate::LegRefused,
                _ => SlotFate::Carried,
            };
        }
        if self.node.is_nullifier_spent(&crate::hash::Hash32(crate::spend_frontier::leaf_to_cm_bytes(nf))) {
            SlotFate::NullifierSpent
        } else if self.node.defi_member_leg_refused(carrier, tuple, leaf_commit, nf) {
            SlotFate::LegRefused
        } else {
            SlotFate::Carried
        }
    }
    fn publish_slots(&mut self, t: &db::DefiSlotsTx) -> SlotsPooled {
        let r = self.node.publish_defi_slots(t);
        let stale = matches!(r, Err(crate::mempool::MempoolError::NullifierWitnessRejected));
        match (pooled(r, "a DeFi batch's slots part is refused by this node's pool"), stale) {
            (true, _) => SlotsPooled::Taken,
            (false, true) => SlotsPooled::StaleWrapper,
            (false, false) => SlotsPooled::Refused,
        }
    }
    fn publish_expire(&mut self, t: &db::DefiExpireTx) -> bool {
        pooled(self.node.publish_defi_expire(t), "a DeFi batch's expiry is refused by this node's pool")
    }
    fn books(&self) -> Vec<DefiBook> {
        (0..db::PAIRS).map(|p| self.node.peg().defi_book_of(p).cloned().unwrap_or_default()).collect()
    }
    fn publish_epoch(&mut self, t: &db::DefiEarnEpochTx) -> bool {
        pooled(self.node.publish_defi_earn_epoch(t), "a pool's EarnEpoch is refused by this node's pool")
    }
}

/// The pool's answer to one slots part ([`DefiHost::publish_slots`]). `StaleWrapper`: a slot's absence wrapper is missing or no
/// longer verifies (`MempoolError::NullifierWitnessRejected`, e.g. its spend epoch closed) — the one refusal a rebuild of the
/// batch's slots with fresh wrappers answers (A-F308, [`DefiLane::keep_slots`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotsPooled {
    Taken,
    StaleWrapper,
    Refused,
}

/// Pool again every kept part the book has not applied; `(taken, refused for a stale wrapper)`.
fn pool_missing_parts<H: DefiHost>(host: &mut H, parts: &[db::DefiSlotsTx], book: &DefiBook) -> (usize, usize) {
    parts.iter().filter(|t| book.slot_parts & (1u8 << (t.part & 7)) == 0).fold((0, 0), |(sent, stale), t| match host.publish_slots(t) {
        SlotsPooled::Taken => (sent + 1, stale),
        SlotsPooled::StaleWrapper => (sent, stale + 1),
        SlotsPooled::Refused => (sent, stale),
    })
}

/// ⛔ S-REASON-DROPPED (A-F148; A-F306, lane speed5-tests, 2026-12-10) — THE ONE WAY THE LANE HANDS ITS OWN OBJECT TO ITS POOL:
/// `true` when pooled; a refusal says the pool's cause once per cause at `door` (`MempoolError::cause`, a fixed line: no slot,
/// share, order or amount). MEASURED why: netsim ui-live-coin-swaps 17b67116c, pair 0's batch 3 stood slotted with its custody run
/// finished from sim 420 s to the run's end at 2,160 s and "settlement out false", and nothing said why: the settlement, expiry,
/// handover and EarnEpoch publishes each reduced the pool's reason to a boolean (only the slots publish said it).
fn pooled<T>(r: Result<T, crate::mempool::MempoolError>, door: &'static str) -> bool {
    match r {
        Ok(_) => true,
        Err(e) => {
            crate::refusal_said::once(door, e.cause());
            false
        }
    }
}

/// ⭐ A-F303 — a batch's slot parts as this custodian pooled them: the batch, the fold step they were pooled at, the parts byte
/// for byte and the wrappers their publication held. One batch's parts at most (≤ `SLOT_PARTS`), dropped when the batch moves.
struct SlotsOut {
    batch: u64,
    at: u64,
    parts: Vec<db::DefiSlotsTx>,
    ws: Vec<([u8; 32], Vec<u8>)>,
}

/// ⭐ A-F303 — how many fold steps a batch's pooled slots may stay off the chain before they are pooled again (the settlement's
/// and the expiry's interval: one constant for every rebroadcast of the lane).
pub const SLOTS_RESEND_STEPS: u64 = EXPIRE_RESEND_STEPS;

/// ⭐ A-F303 — whether slots pooled for `batch` at fold step `at` are due to go again: the book is still on that batch, its slots
/// have not all applied, and `SLOTS_RESEND_STEPS` have passed since they were last pooled. Pure.
#[must_use]
pub fn slots_resend_due(batch: u64, at: u64, book: &DefiBook, score: u64) -> bool {
    batch == book.batch && !book.slotted && score >= at.saturating_add(SLOTS_RESEND_STEPS)
}

/// ⭐ A PAIR'S LANE STANDING — what decides whether this custodian works the open batch, every field public or node-local:
/// the book's batch, whether its slots applied (and which parts), whether this custodian's shares are the book's, whether it
/// sent the batch's slots, whether a run stands and whether its settlement is out. Said once per change (`say_standing`), so a
/// pair that stops says where (MEASURED netsim `ui-live-coin-swaps` c8d43db05: pair 0 stopped at batch 3 after a fold reorg and
/// no line said which of three silent sit-outs held it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LaneStanding {
    batch: u64,
    slotted: bool,
    slot_parts: u8,
    shares_are_the_books: bool,
    slots_sent: bool,
    run: bool,
    published: bool,
}

impl LaneStanding {
    fn line(&self, pair: u8) -> String {
        // DIGITAL-CASH-PRIVACY-REVIEWED: a public batch number, the book's public slot bits and this node's own lane flags; no
        // order, amount, share or key
        format!(
            "[defi-lane] pair {pair} standing: batch {} · slots applied {} (parts {:#06b}) · this custodian's shares are the book's {} · \
             slots sent {} · run {} · settlement out {}",
            self.batch, self.slotted, self.slot_parts, self.shares_are_the_books, self.slots_sent, self.run, self.published
        )
    }
}

/// The largest settlement chunk a custodian publishes: one transaction's weight less a margin for the wrapper.
pub const SETTLE_CHUNK_BYTES: usize = crate::params::MAX_TX_WEIGHT_BYTES as usize - 64 * 1024;

/// One lane message, as gossip carries it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DefiMpcMsg {
    /// the sender's encapsulation to each other custodian (`(to, ML-KEM ciphertext)`)
    Hello { batch: u64, from: u32, cts: Vec<(u32, Vec<u8>)>, copy: u32 },
    /// key confirmation: a tag under the candidate pair key the sender derived for `(from, to)`
    Confirm { batch: u64, from: u32, to: u32, tag: [u8; TAG] },
    /// one engine message to `to`, under the pair key: `seq` numbers the sender's messages to `to` in this batch
    Data { batch: u64, from: u32, to: u32, seq: u64, body: Vec<u8>, copy: u32 },
    /// the sender's settlement part, tagged per recipient (`(to, tag)`) over its encoding
    Part { batch: u64, from: u32, part: Vec<u8>, tags: Vec<(u32, [u8; TAG])>, copy: u32 },
    /// ⭐ spec §18.12 — a buyer's order slot (`claim = false`) or claim slot, gossiped to the custody set for its batch's slots
    Submit { claim: bool, body: Vec<u8> },
    /// the receiver's cumulative acknowledgement: it has placed every `Data` from `to` to `from` below `next` (BORROWED: TCP's
    /// cumulative ACK). The sender re-sends what is not acknowledged, so one gossip copy lost on a dropped link never stalls
    /// the run (MEASURED 2026-11-08, real nodes: four batches in a row aborted on a 60 s receive while the two custodians'
    /// Tor links dropped and recovered, and every one refunded).
    /// Tagged under the pair key (`ack_tag`), as `Confirm` and `Part` are: a forged acknowledgement would stop a re-send.
    Ack { batch: u64, from: u32, to: u32, next: u64, tag: [u8; TAG], copy: u32 },
}
// `copy` (on every kind that is sent again): which re-send this is, outside every tag and body and read by nobody. Every relay
// drops a byte-identical message it has seen (`DefiLane::seen`), so without it a re-send would stop at the first relay that
// passed the lost copy; the receiver still places each message exactly once (by `seq`, by sender, by key).

impl DefiMpcMsg {
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        postcard::to_allocvec(self).ok()
    }
    /// One canonical encoding, bounded: at most `MAX_ROSTER` entries per message, an engine message of at most 2^20 field
    /// elements, a part of at most two proofs' bound.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let m: Self = crate::chain_object::decode_exact(bytes)?;
        let ok = match &m {
            Self::Hello { cts, .. } => cts.len() <= db::MAX_ROSTER && cts.iter().all(|(_, c)| c.len() == crate::pqkem::ciphertext_len()),
            Self::Confirm { .. } => true,
            Self::Data { body, .. } => body.len() <= (32 << 20) + TAG,
            Self::Part { part, tags, .. } => part.len() <= 2 * db::MAX_PROOF_BYTES && tags.len() <= db::MAX_ROSTER,
            Self::Submit { body, .. } => body.len() <= 3 * db::MAX_PROOF_BYTES,
            Self::Ack { .. } => true,
        };
        ok.then_some(m)
    }
}

/// One filed order share: (the order's index in its batch's book, its epoch, the epoch key's ciphertext, this custodian's sealed share).
type FiledOrder = (u32, u64, Vec<u8>, Vec<u8>);

/// File `entry` in `list` once: an order already there (the same sealed bytes — a fold's replay of its slots) keeps one entry and
/// takes the index the chain named last (a re-fold may renumber a batch's slots). `true` when the list changed.
fn file_order(list: &mut Vec<FiledOrder>, entry: FiledOrder) -> bool {
    match list.iter_mut().find(|e| e.1 == entry.1 && e.2 == entry.2 && e.3 == entry.3) {
        Some(e) if e.0 == entry.0 => false,
        Some(e) => {
            e.0 = entry.0;
            true
        }
        None => {
            list.push(entry);
            true
        }
    }
}

/// What a custodian keeps across restarts.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CustodyFile {
    /// its pool shares (`None` until it captured them from the launch)
    me: Option<CustodianState>,
    /// the open batch and the sealed share of each of its orders, as the blocks carried them (index, epoch, epoch ct, mine)
    batch: u64,
    orders: Vec<(u32, u64, Vec<u8>, Vec<u8>)>,
    /// the next batch's orders, placed while the open one clears (spec §18.11)
    #[serde(default)]
    queued: Vec<(u32, u64, Vec<u8>, Vec<u8>)>,
    /// the state its run for a batch left, pending the chain's settlement
    next: Option<(u64, CustodianState)>,
    /// ⭐ A-F296 — `me` as it stood before its last adoption (undo data, as Bitcoin Core's rev files keep a block's undo): a fold
    /// reorg that takes the adopted settlement back off the chain moves the book back to the state this one commits to
    #[serde(default)]
    prev: Option<CustodianState>,
    /// ⭐ spec §18.11 — as a NEW custodian of an open handover: the sub-shares it captured (old custodian index, its state), and
    /// the pool state its acceptance commits to, pending the switch
    #[serde(default)]
    handover_subs: Vec<(u32, dcu::SubShare)>,
    #[serde(default)]
    handover_next: Option<CustodianState>,
}

impl CustodyFile {
    /// ⭐ A-F296 — THE ONE DECIDER OF WHICH POOL SHARES A CUSTODIAN RUNS WITH: the chain's book is the source of truth and this file
    /// its cache, so of the states the file holds — `me`, `prev` (before its last adoption) and `next` (its pending run's) — the one
    /// the book commits to (`is_the_books`) becomes `me`, and the `me` it replaces becomes `prev`. A settlement folding moves the
    /// book to `next`; a fold reorg that takes it back off the chain moves the book back to `prev`; the same settlement re-folding
    /// moves it forward again — each is followed, in either direction. `false` when none is the book's: the custodian then holds
    /// nothing the book names and its audit is refused, on this pool only (fail closed). Pure: pinned directly.
    /// ⛔ A-F313 (lane speed5-tests, 2026-12-10) — REBUILT, not given a third branch: a fold reorg can take a pool back MORE than one
    /// settlement (MEASURED netsim ui-live-coin-swaps 362719af7: pair 0's book went from batch 6 back to batch 4, and aab896f5c: both
    /// pairs stood at batch 4 with "shares are the book's false" to the run's end, the hour's close never settled, no Earn raise).
    /// With one undo state the custodian held nothing the book named and sat out every batch after, for good. Now every state
    /// `me` gives up is kept in `undo` (Bitcoin Core keeps a block's undo data for every block a reorg can reach), newest last,
    /// at most [`UNDO_KEEP`]: as deep as a fold reorg can reach in settlements. The book's state is found among `me`, `prev`, the
    /// undo ring (newest first) and `next`, and adopted; the `me` it replaces becomes `prev` and joins the ring.
    /// AFTER A YEAR of reorgs: one state, one undo state, one pending state and at most [`UNDO_KEEP`] undo states, never more.
    fn follow_book(&mut self, undo: &mut Vec<CustodianState>, book: &DefiBook, i: usize) -> bool {
        let the_books = |s: &CustodianState| s.is_the_books(book, i);
        if self.me.as_ref().is_some_and(the_books) {
            return true;
        }
        let found = if self.prev.as_ref().is_some_and(the_books) {
            self.prev.take()
        } else if let Some(k) = undo.iter().rposition(the_books) {
            Some(undo.remove(k))
        } else if self.next.as_ref().is_some_and(|(_, n)| the_books(n)) {
            self.next.take().map(|(_, n)| n)
        } else {
            return false;
        };
        let Some(state) = found else { return false };
        self.adopt(undo, state);
        true
    }

    /// ⭐ A-F314 — THE ONE WRITE OF THE POOL SHARES A CUSTODIAN RUNS WITH (S-ONE-DECIDER "defi: the pool shares a custodian runs
    /// with"): `state` becomes `me`, and the `me` it replaces becomes `prev` and the newest of the undo ring (at most
    /// [`UNDO_KEEP`]), so a reorg can always give it back (`follow_book`). Every writer goes through here: a book-named state
    /// (`follow_book`), the launch capture (`absorb`) and a custody handover's adoption (`handover_tick`). MEASURED why: the
    /// handover adoption wrote `me` directly and kept no undo, so a reorg back across a handover left the custodian holding no
    /// state the book names (the A-F313 stall, by a second writer).
    fn adopt(&mut self, undo: &mut Vec<CustodianState>, state: CustodianState) {
        undo.retain(|s| *s != state);
        if let Some(old) = self.me.replace(state) {
            undo.retain(|s| *s != old);
            undo.push(old.clone());
            if undo.len() > UNDO_KEEP {
                undo.remove(0);
            }
            self.prev = Some(old);
        }
    }
}

/// A custodian's links for one run: the engine's sends leave through `out` (the lane encrypts and gossips them); each peer's
/// messages arrive, in order, on its own channel.
struct LaneComm {
    me: usize,
    n: usize,
    out: Sender<(usize, Vec<F255>)>,
    inbox: Vec<Receiver<Vec<F255>>>,
    self_tx: Sender<Vec<F255>>,
    /// raised when the lane drops the run (its batch moved on: settled or expired) — the only end of a wait
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Comm for LaneComm {
    fn me(&self) -> usize {
        self.me
    }
    fn n(&self) -> usize {
        self.n
    }
    fn send(&mut self, to: usize, msg: Vec<F255>) {
        // a closed channel means the lane dropped the run (its batch closed); the engine's next receive ends it
        if to == self.me {
            let _ = self.self_tx.send(msg);
        } else {
            let _ = self.out.send((to, msg));
        }
    }
    /// A run lives as long as its batch, never as long as one wait: a peer's link can be silent for minutes and recover
    /// (MEASURED 2026-11-08, real nodes: every batch aborted on a 60 s receive while the custodians' Tor links dropped and
    /// came back, and every one refunded). It waits in [`PEER_WAIT_MS`] slices until the message comes or the lane drops
    /// the run; the batch's own expiry is the bound, as before.
    fn recv(&mut self, from: usize) -> Option<Vec<F255>> {
        loop {
            match self.inbox[from].recv_timeout(std::time::Duration::from_millis(PEER_WAIT_MS)) {
                Ok(m) => return Some(m),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) if !self.stop.load(std::sync::atomic::Ordering::Relaxed) => {}
                Err(_) => return None,
            }
        }
    }
}

/// The handshake and the run of one batch.
struct Run {
    batch: u64,
    /// my encapsulation secrets to each peer and their ciphertexts (re-sent until every peer answered)
    ss_to: BTreeMap<u32, [u8; 32]>,
    cts: Vec<(u32, Vec<u8>)>,
    hello_sent_ms: u64,
    /// each peer's candidate pair keys (one per distinct handshake naming it, at most [`MAX_CANDIDATES`]) and whether this
    /// custodian sent its confirmation under each; the pair keys the peers CONFIRMED
    cand: BTreeMap<u32, Vec<([u8; 32], bool)>>,
    keys: BTreeMap<u32, [u8; 32]>,
    /// peers whose handshake arrived AGAIN after this custodian confirmed their key — `(an answer is due, when it last
    /// answered one)`: its
    /// confirmation is sent to them again (TCP's shape: a repeated SYN is answered with the SYN-ACK again), at most once per
    /// [`HELLO_RESEND_MS`] each. A peer still sending its handshake has not received this custodian's confirmation, and a
    /// custodian whose engine started sends no other handshake message, so a lost confirmation left the peer waiting for
    /// the batch's whole window (MEASURED 2026-11-09, real nodes: pair 0's batch 2 closed after 2,340 s with "1 engine
    /// message sent, 0 placed from peers" on one custodian while the other never started). Bounded by the roster.
    reconfirm: BTreeMap<u32, (bool, u64)>,
    /// the engine, once started: its outbox, each peer's inbox and expected sequence, the sequence of my sends, its result
    started: bool,
    out_rx: Option<Receiver<(usize, Vec<F255>)>>,
    in_tx: BTreeMap<u32, Sender<Vec<F255>>>,
    next_in: BTreeMap<u32, u64>,
    held_in: BTreeMap<(u32, u64), Vec<F255>>,
    seq_out: BTreeMap<u32, u64>,
    /// every `Data` sent and not yet acknowledged by its recipient (`(to, seq)`), re-sent every [`HELLO_RESEND_MS`]; this
    /// custodian's own part, re-sent on the same cadence until the run ends. Bounded by the engine's lock-step rounds: a
    /// round's messages are acknowledged before the peer's next round can need them.
    /// each with where its latest copy is ([`Sent`]) and whether it was re-sent since (Karn's rule)
    unacked: BTreeMap<(u32, u64), Sent>,
    my_part: Option<Sent>,
    /// the re-send timer: when it was started (`None` = not running) and its wait ([`Rto`], RFC 6298)
    timer_ms: Option<u64>,
    rto: Rto,
    /// the copy counter of this custodian's re-sends (see `DefiMpcMsg`'s `copy`)
    copies: u32,
    /// an engine message was placed since the last acknowledgement went out
    ack_due: bool,
    result: Option<std::thread::JoinHandle<Result<RunOut, &'static str>>>,
    /// the parts gathered (mine included) and the outcome every custodian agreed
    parts: BTreeMap<u32, CustodianPart>,
    /// `(tick, sells, j_min, complaint set, phase-1 digests)`
    agreed: Option<(i64, bool, u64, Vec<u32>, Vec<[u64; 4]>)>,
    /// ⭐ Earn step 3 — an EARNEPOCH run (`Some(raise)`; its run id is [`epoch_run_id`]) instead of a batch's: its parts and
    /// the `(rate, phase-1 digests)` every custodian agreed
    epoch: Option<u64>,
    eparts: BTreeMap<u32, db::EpochPart>,
    eagreed: Option<(u64, Vec<[u64; 4]>)>,
    published: bool,
    /// ⭐ A-F300 — the door's verdict on this run's settlement, judged once before it is first published (`None` = not yet):
    /// `Some(false)` is never published (the batch expires and refunds), as `defi_custody::run_batch` refuses it
    door: Option<bool>,
    /// the settlement's non-closing chunks are out (spec §18.11); the closing one follows once the book holds them
    chunks_out: bool,
    /// the engine's stop: raised when this run is dropped (`Drop`), ending any wait it is in
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// when the engine started (unix ms, 0 = not yet) and how many engine messages from peers this run placed
    started_ms: u64,
    placed: u64,
    /// ⭐ THE RUN'S OWN TRAFFIC, for its closing line ([`Run::traffic`]) — one run names where its time went: engine messages
    /// first sent and sent again `(count, bytes)`, part copies, every other lane message (handshake, confirmation,
    /// acknowledgement), the summed wait of first copies in this node's own queue and of clean round trips `(ms, samples)`,
    /// and what this lane heard from the wire meanwhile `(new, new bytes, repeats)` — each new one relayed once.
    /// O1-FOOTPRINT-REVIEWED: fixed-width counters, one run at a time.
    sent_first: (u64, u64),
    sent_again: (u64, u64),
    part_sent: (u64, u64),
    sent_other: (u64, u64),
    queue_wait: (u64, u64),
    rtt: (u64, u64),
    heard: (u64, u64, u64),
}

/// What a run's engine returns: a batch's party result, or an EarnEpoch's.
enum RunOut {
    Batch(dcu::PartyOut),
    Epoch(dcu::EpochOut),
}

/// ⭐ Earn step 3 — the run id of the EarnEpoch completing raise `raise`: the top bit set, so it is never a batch number (each
/// run's handshake, pair keys and message nonces are keyed by its id).
#[must_use]
pub fn epoch_run_id(raise: u64) -> u64 {
    (1u64 << 63) | raise
}

pub use crate::defi_batch::epoch_due;

/// Where a sent copy is (RFC 6298 §5.1 times a segment from its TRANSMISSION): handed to the cell channel this tick, queued
/// there at a departure mark (`CellChannel::last_queued_mark`), or gone from this node — its last cell handed to the
/// transport — at a known time. A copy still in this node's own outbound queue has not been sent: it is never timed, and
/// never sent again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leave {
    Handed,
    At(i64),
    Left(u64),
}

/// One sent message awaiting its acknowledgement, or this custodian's part awaiting the run's end.
struct Sent {
    msg: DefiMpcMsg,
    /// when its latest copy was handed to the channel (unix ms)
    copy_ms: u64,
    /// re-sent since its first copy (Karn's rule: its acknowledgement gives no sample)
    resent: bool,
    leave: Leave,
}

impl Sent {
    fn new(msg: DefiMpcMsg, now_ms: u64) -> Self {
        Sent { msg, copy_ms: now_ms, resent: false, leave: Leave::Handed }
    }
    /// At the start of a pump (one per tick, so the runtime has handed back the mark of every copy the last pump sent):
    /// when the latest copy left this node, if it left just now (`departed`: the channel's departure count now).
    fn resolve(&mut self, departed: i64, now_ms: u64) -> Option<u64> {
        match self.leave {
            // SAFE-FALLBACK: a whole tick passed and no mark came back (a lane driven without a cell channel, as the
            // in-process pins drive it): it is timed from its hand-off, the timer this lane had before departure marks —
            // it re-sends, never withholds a re-send.
            Leave::Handed => self.leave = Leave::Left(self.copy_ms),
            Leave::At(mark) if departed >= mark => self.leave = Leave::Left(now_ms),
            _ => return None,
        }
        self.left_at()
    }
    /// When its latest copy left this node, if it has.
    fn left_at(&self) -> Option<u64> {
        match self.leave {
            Leave::Left(t) => Some(t),
            _ => None,
        }
    }
}

impl Run {
    /// DIGITAL-CASH-PRIVACY-REVIEWED: message counts, byte totals and waits fixed by the batch's constant slot shape and this
    /// node's own link, to this node's own log; no order, amount, owner, key or share.
    fn traffic(&self) -> String {
        let mb = |b: u64| b as f64 / 1e6;
        let mean = |(sum, n): (u64, u64)| if n == 0 { 0 } else { sum / n };
        format!(
            "engine messages sent {} ({:.2} MB), sent again {} ({:.2} MB); part copies {} ({:.2} MB); other lane messages {} ({:.2} MB); \
             mean wait in this node's own queue {} ms over {}; mean round trip {} ms over {}; heard {} new ({:.2} MB, each relayed once), {} repeats",
            self.sent_first.0,
            mb(self.sent_first.1),
            self.sent_again.0,
            mb(self.sent_again.1),
            self.part_sent.0,
            mb(self.part_sent.1),
            self.sent_other.0,
            mb(self.sent_other.1),
            mean(self.queue_wait),
            self.queue_wait.1,
            mean(self.rtt),
            self.rtt.1,
            self.heard.0,
            mb(self.heard.1),
            self.heard.2
        )
    }
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// The lane's off-lock worker: `f` on its own thread, carrying THIS thread's simulator arm (`usdm_agg::tree_ssa::arm_sim_double`,
/// the documented hand-off "a thread that spawns a worker reads this and arms the worker with it"). Outside a `sim-double` test build
/// both calls do nothing, so a node spawns exactly as `std::thread::spawn` did. MEASURED why (netsim `ui-live-btc-exit`, 2a96ee493,
/// 12-09): `slots_due`'s worker proved every cover leg's spend wrapper for real (`canon_cover_leg` → `CanonCarrier::spend_note` →
/// `absence_u::prove_spend` → `ssa_door::prove_at`) on a simulated node whose step thread was armed; most of the test's sampled wall.
fn spawn_worker<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> std::thread::JoinHandle<T> {
    let armed = usdm_agg::tree_ssa::sim_double_armed();
    std::thread::spawn(move || {
        usdm_agg::tree_ssa::arm_sim_double(armed);
        f()
    })
}

impl Drop for Run {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        // a batch that closed on a run still going: how far it got, so a slow engine is told apart from a peer that never
        // answered. DIGITAL-CASH-PRIVACY-REVIEWED: the public batch number, a duration and message counts fixed by the
        // batch's constant slot shape, to this node's own log; no order, amount, owner or key.
        if self.started_ms > 0 && self.result.is_some() {
            eprintln!(
                "[defi-lane] batch {} closed with this custodian's run unfinished after {} s: {} engine message(s) sent, {} placed from peers, {} unacknowledged — {}",
                self.batch,
                unix_ms().saturating_sub(self.started_ms) / 1000,
                self.seq_out.values().sum::<u64>(),
                self.placed,
                self.unacked.len(),
                self.traffic()
            );
        }
    }
}

/// ⭐ THE CUSTODIAN'S LANE.
pub struct DefiLane {
    /// ⭐ §18.14 — the pair this lane runs
    pub pair: u8,
    /// ⭐ A-F114 — this member's cover share for a batch in proving (the batch, its job), and the last batch it delivered
    share_job: Option<(u64, std::sync::mpsc::Receiver<Option<CoverShare>>)>,
    share_sent: Option<u64>,
    /// ⭐ A-F114 — relays of the wrappers this lane proved (`postcard((legs, wrappers))`, the `WireMsg::CanonWrappers` body), for
    /// the runtime to send (`NodeRuntime`'s lane loop drains it)
    pub wrapper_relay: Vec<Vec<u8>>,
    path: Option<std::path::PathBuf>,
    file: CustodyFile,
    /// ⛔ A-F313: the pool states this custodian gave up, newest last, at most [`UNDO_KEEP`] (`CustodyFile::follow_book`). Kept in
    /// a SIBLING file beside the custody file ([`undo_path`]), so the custody file's one encoding is unchanged and an older build
    /// reads its file as before; a lost undo file costs only reorgs deeper than one adoption, the custody file's `prev` remains.
    /// CACHE-ONLY: the chain's book commitments decide which state is used (`is_the_books`); this ring only holds candidates.
    undo: Vec<CustodianState>,
    /// this custodian's custody KEM pair (the key the book's roster names) and its index there
    kem: Option<(Vec<u8>, Vec<u8>)>,
    me_index: Option<u32>,
    run: Option<Run>,
    /// messages that arrived before this custodian's own run of their batch began (bounded: one handshake per peer, and
    /// the engine messages a peer can send before its first answer)
    early_hello: BTreeMap<(u64, u32), Vec<u8>>,
    early: Vec<DefiMpcMsg>,
    /// the lane messages this node has relayed or sent itself (their hashes), so each is relayed once and its own is never
    /// relayed back; O1-FOOTPRINT-REVIEWED: cleared at [`SEEN_MAX`] (a re-relay of an old message is harmless: its addressee
    /// drops a repeated sequence number)
    seen: std::collections::HashSet<[u8; 32]>,
    /// the cell channel's departure count as of this tick (`CellChannel::departed_net`, set by the runtime before each tick)
    departed: i64,
    /// the batch at which this custodian last published a handover Open, Deal and Accept (each once per batch)
    handover_open_sent: Option<u64>,
    handover_deal_sent: Option<u64>,
    handover_accept_sent: Option<u64>,
    /// ⭐ spec §18.12 — the order and claim slots the custody set holds for the next batch's slots, oldest first.
    /// O1-FOOTPRINT-REVIEWED: at most `4 × SLOTS` each (an older one is dropped first); a placed or spent one leaves.
    pending_orders: Vec<db::DefiOrderTx>,
    pending_claims: Vec<db::DefiClaimTx>,
    /// the batch whose slots this custodian published
    slots_sent: Option<u64>,
    /// ⭐ A-F303 — the open batch's slot parts exactly as this custodian pooled them, with their wrappers and the fold step it
    /// pooled them at ([`DefiLane::keep_slots`]); `None` once the batch moves on. CACHE-ONLY: the chain's book decides.
    slots_out: Option<SlotsOut>,
    /// the batch whose slots are being built off the tick thread (covers' proofs and legs), and where they arrive
    slot_job: Option<(u64, std::sync::mpsc::Receiver<Option<(Vec<db::DefiSlotsTx>, Vec<([u8; 32], Vec<u8>)>)>>)>,
    /// the batch whose expiry this node last pooled, and the fold step it did so at
    expire_sent: Option<(u64, u64)>,
    /// ⭐ A-F299 — the book the current batch run was begun over ([`DefiBook::run_inputs`]); the run is dropped when the book's
    /// differs (a re-fold moved what its audit reads). CACHE-ONLY: the chain's book decides; `None` while no batch run stands.
    run_inputs: Option<[u8; 32]>,
    /// ⭐ A-F299 — the batch whose settlement this custodian last published, and the fold step it did so at
    settle_sent: Option<(u64, u64)>,
    /// the lane's standing as last said ([`LaneStanding`]): a line is written only when it changes, so a pair that stops moving
    /// says where it stopped once (CACHE-ONLY: a log's memory, decides nothing)
    said: Option<LaneStanding>,
    /// ⭐ Earn step 3 — this custodian's shares of EVERY pair's closed window `(lines, salt)` (pair order), handed in by the
    /// runtime before each tick from each pair's lane ([`DefiLane::close_lines`]): what pair 0's lane runs an EarnEpoch over.
    /// CACHE-ONLY: a copy of this custodian's own files' state, refreshed every tick; the book's close commitments decide.
    epoch_lines: Vec<Option<([Word; ba::CLOSE_LINES], [Fa4; 4])>>,
    /// ⛔ A-F316 — an EarnEpoch run that STOPPED (its engine answered an error): `pump` raises it, `epoch_tick` drops the run and
    /// begins the raise again from `epoch_retry_at` (a fold step). Before, the stopped run stayed with `epoch == due`, and the
    /// raise number never changes until the raise lands, so no run ever began again: a wait with no end (S-WAIT).
    epoch_run_stopped: bool,
    epoch_retry_at: u64,
}

/// ⭐ THE BATCH'S SLOTS from its real orders and claims (oldest first) and covers to exactly `SLOTS` each, every cover's leg
/// proven from one of `books` (gathered on the tick thread), in the custody's random order (a cover's position names nothing).
/// ⭐ A-F114 — ONE switch-form cover leg (the builder's covers and a committee member's share alike): the leaf an output of
/// the window span's first record (`i` picks which), the production carrier over the span, the wrapper for the cover's
/// own `(nf, lc = P(P(leaf, nf), blind))` (the claim and order proofs' own cross-bind spelling). Returns the leg the cover
/// proof takes (no member carrier, no tuple) and `(nf bytes, lc, held wrapper bytes)`.
/// ⛔ A-F255: `word` is the cover's KEY WORD — its carrier entry is laid at it and its tag published under it: a cover order's
/// drawn lane's word (`defi_custody::cover_order`, distributed as a real note's), a cover claim's 0 (every claim's word).
/// ⛔ COVER-ANY-OUTPUT (2026-12-07): the leaf is the `i`-th output of the WHOLE window (`defi_custody::cover_leaf_of`), never of
/// its first record alone: a window whose first record carried no output made no cover, so no batch was ever published. Each
/// exit says why once (`defi_custody::COVER_UNMADE`). The wrapper states its own cross-bind `lc` (`CanonAbsence::lc`), as a
/// wallet's does (SAT-PRIV step 4), so the slot door can tell a wrapper of another send of a slot from a refused one.
/// `pub` as its siblings `build_cover_share` and `build_slots` are: the A-F263 pin that calls it compiles in `usdmd-node`, the crate
/// above this one (the crate split), where a `pub(crate)` item is out of reach.
pub fn canon_cover_leg(w: &CanonCoverWindow, i: usize, nf: [u64; 8], blind: [u64; 8], word: u64) -> Option<(dcu::CoverLeg, ([u8; 32], crate::spend_frontier::Digest4, Vec<u8>))> {
    let say = |why: &'static str| {
        crate::refusal_said::once(dcu::COVER_UNMADE, why);
    };
    let Some(leaf) = dcu::cover_leaf_of(&w.recs, i) else {
        say("the cover window carries no output to make a cover's note at");
        return None;
    };
    let nf_b = crate::spend_frontier::leaf_to_cm_bytes(nf);
    let c = usdm_decider::poseidon2_compress::compress;
    let lc = c(&c(&leaf, &nf), &blind);
    let mut car = crate::canon_carrier_core::CanonCarrier::starting_at(crate::canon_chain::to_lanes(&w.start_end), w.start_index);
    let entry = (crate::canon_chain::tag_lanes(&nf_b), crate::canon_chain::to_lanes(&leaf), <Fa4 as p3_field::PrimeCharacteristicRing>::from_u64(word));
    car.pending = vec![entry];
    for (k, (tags, leaves)) in w.recs.iter().enumerate() {
        let idx = w.start_index + k as u64;
        if car.absorb(idx, &crate::canon_chain::record(tags, leaves, idx)).is_err() {
            say("the cover's carrier refused a record of its window");
            return None;
        }
    }
    // ⛔ DEFI-COVER-WINDOW: spent as a real slot is (`CanonCarrier::spend_note`): held when its leaf is in the closed epoch, the made
    // tail when it is in the open records after it; `spend(0, …)` took only the first
    let Ok((proof, end, now, r, epoch)) = car.spend_note(entry, crate::canon_chain::to_lanes(&blind), &crate::canon_carrier_core::WindowAnchor::default()) else {
        say("the cover's absence wrapper did not prove over its window");
        return None;
    };
    let ol = crate::canon_chain::of_lanes;
    let Ok(held) = postcard::to_allocvec(&vec![crate::nf_sparse::CanonAbsence { proof, end: ol(&end), now: ol(&now), r: ol(&r), epoch, window_of: [0; 32], lc }]) else {
        say("the cover's wrapper did not encode");
        return None;
    };
    // ⭐ B4: the slot's tag is the cover note's epoch tag (its nullifier is the carrier's private entry)
    let mut t0 = usdm_decider::whir_rec_block::epoch_tag(&nf, epoch);
    t0[0] = word; // ⛔ A-F255: the word its entry was laid at (the wrapper door reads it, `canon_chain::tag_bucket`)
    let tag = crate::spend_frontier::leaf_to_cm_bytes(t0);
    let _ = nf_b;
    Some(((leaf, Vec::new(), Vec::new(), lc), (tag, lc, held)))
}

/// ⭐ A-F114 — A COMMITTEE MEMBER'S SHARE OF A BATCH'S COVERS (audit 23:30): `k` covers (claims first, then orders) proven to
/// the window span `w` under this member's own `key`, with their wrappers. Submitted to the batch's intake as ordinary slots
/// (a cover is told from a real slot by nothing), so the builder proves only what the shares leave.
pub fn build_cover_share(
    book: &DefiBook,
    epoch: u64,
    pk: &crate::epoch_key::EpochPublicKey,
    k: usize,
    key: &[u8; 32],
    w: &CanonCoverWindow,
) -> Option<(Vec<db::DefiClaimTx>, Vec<db::DefiOrderTx>, Vec<([u8; 32], crate::spend_frontier::Digest4, Vec<u8>)>)> {
    let next = std::cell::Cell::new(0usize);
    let out: std::cell::RefCell<Vec<([u8; 32], crate::spend_frontier::Digest4, Vec<u8>)>> = std::cell::RefCell::new(Vec::new());
    let leg_for = |nf: [u64; 8], blind: [u64; 8], word: u64| -> Option<dcu::CoverLeg> {
        let i = next.get();
        next.set(i + 1);
        let (leg, held) = canon_cover_leg(w, i, nf, blind, word)?;
        out.borrow_mut().push(held);
        Some(leg)
    };
    let (mut claims, mut orders) = (Vec::new(), Vec::new());
    for j in 0..k {
        let kk = *blake3::Hasher::new_keyed(key).update(b"share").update(&(j as u64).to_le_bytes()).finalize().as_bytes();
        if j < k.div_ceil(2) {
            claims.push(dcu::cover_claim(book.pair, &leg_for, &kk, w.open_epoch())?);
        } else {
            orders.push(dcu::cover_order(book, epoch, pk, &leg_for, &kk, w.open_epoch())?);
        }
    }
    Some((claims, orders, out.into_inner()))
}

type CoverShare = (Vec<db::DefiClaimTx>, Vec<db::DefiOrderTx>, Vec<([u8; 32], crate::spend_frontier::Digest4, Vec<u8>)>);

pub fn build_slots(
    book: &DefiBook,
    epoch: u64,
    pk: &crate::epoch_key::EpochPublicKey,
    mut orders: Vec<db::DefiOrderTx>,
    mut claims: Vec<db::DefiClaimTx>,
    books: &[([u8; 32], crate::member_witness::MemberWitnessBook)],
    key: &[u8; 32],
    canon: Option<&CanonCoverWindow>,
) -> Option<(Vec<db::DefiSlotsTx>, Vec<([u8; 32], Vec<u8>)>)> {
    let next = std::cell::Cell::new(0usize);
    let wrappers: std::cell::RefCell<Vec<([u8; 32], Vec<u8>)>> = std::cell::RefCell::new(Vec::new());
    // ⛔ A-F255: `word` lays a canon cover's entry (a member leg names no word)
    let leg_for = |nf: [u64; 8], blind: [u64; 8], word: u64| -> Option<dcu::CoverLeg> {
        let i = next.get();
        next.set(i + 1);
        // ⭐ A-F114 — UNDER THE CONSTANT CHAIN A COVER'S LEG IS ITS OWN WRAPPER, never a member leg: its leaf an output of
        // the window span's first record, its one-note list followed over the span by the production carrier
        // (`canon_carrier_core::CanonCarrier`), the wrapper bound to the cover's own `(nf, lc)` with
        // `lc = P(P(leaf, nf), blind)` (the claim and order proofs' own cross-bind spelling). The wrapper is held under the
        // cover's nullifier for the slots' publication. A cover mints 0 by its own proof; a cover that cannot be proven
        // gives no batch (the batch waits).
        // (decided by the window the tick thread passed, never this thread's switch: a test turns the switch on per thread)
        if let Some(w) = canon {
            let (leg, (nf_b, _, held)) = canon_cover_leg(w, i, nf, blind, word)?;
            wrappers.borrow_mut().push((nf_b, held));
            return Some(leg);
        }
        let (cm, mb) = books.get(i % books.len().max(1))?;
        let (carrier, tuple) = mb.carrier_for(cm, nf, blind, &[0u8; 32], &[0u8; 32]).ok()?;
        let mut tb = Vec::with_capacity(crate::member_transition::MEMBER_TUPLE_BYTES);
        crate::member_transition::write_tuple(&tuple, &mut tb);
        Some((crate::spend_frontier::note_leaf_of(cm), carrier, tb, tuple.leaf_commit))
    };
    while orders.len() < db::SLOTS {
        let k = *blake3::Hasher::new_keyed(key).update(b"order").update(&(orders.len() as u64).to_le_bytes()).finalize().as_bytes();
        orders.push(dcu::cover_order(book, epoch, pk, &leg_for, &k, canon.map_or(0, CanonCoverWindow::open_epoch))?);
    }
    while claims.len() < db::SLOTS {
        let k = *blake3::Hasher::new_keyed(key).update(b"claim").update(&(claims.len() as u64).to_le_bytes()).finalize().as_bytes();
        claims.push(dcu::cover_claim(book.pair, &leg_for, &k, canon.map_or(0, CanonCoverWindow::open_epoch))?);
    }
    let mut perm = blake3::Hasher::new_keyed(key).update(b"perm").finalize_xof();
    let mut shuffle = |len: usize| -> Vec<usize> {
        let mut idx: Vec<usize> = (0..len).collect();
        for i in (1..len).rev() {
            let mut b = [0u8; 8];
            perm.fill(&mut b);
            idx.swap(i, (u64::from_le_bytes(b) % (i as u64 + 1)) as usize);
        }
        idx
    };
    let po = shuffle(orders.len());
    let pc = shuffle(claims.len());
    let Some(parts) = db::DefiSlotsTx::parts(book.pair, book.batch, po.into_iter().map(|i| orders[i].clone()).collect(), pc.into_iter().map(|i| claims[i].clone()).collect()) else {
        crate::refusal_said::once(dcu::COVER_UNMADE, "the batch's slots did not split into its parts");
        return None;
    };
    Some((parts, wrappers.into_inner()))
}

/// A batch's slots as its build thread answers them: the parts, and every wrapper the publication must find held.
type SlotBuild = Option<(Vec<db::DefiSlotsTx>, Vec<([u8; 32], Vec<u8>)>)>;

/// ⭐ START A BATCH'S SLOT BUILD off the tick thread (covers take ≈ 1–2 s each, ~9 s each under the constant chain: a span and a
/// wrapper), so the node keeps producing meanwhile; the receiver answers [`build_slots`]'s parts and wrappers.
/// ⛔ A-F292 — THE BATCH CARRIES ITS CHOSEN SLOTS' WRAPPERS FROM THE MOMENT IT CHOSE THEM. A slot is chosen live on the wrapper its
/// holder relayed (`slot_live`), but that wrapper sits in the node's held store (`Node::canon_held_wrappers`, a FIFO of
/// `CANON_HELD_MAX` shared with every relayed spend), and the store moves on while the covers are proven; the publication then
/// found no wrapper for a chosen slot (`publish_defi_slots`: `NullifierWitnessRejected`). MEASURED (netsim `ui-live-coin-swaps`,
/// a569f794f, 2026-12-09): every part of every batch was refused so from the first batch on, and no order was ever batched. So
/// each chosen slot's wrapper is captured here and answered with the covers', and the tick holds them all again just before the
/// publication (`hold_wrappers`): the pair published is the pair chosen, a witness captured at the instant it was read (AGENTS.md
/// §6). After a year of reorgs and restarts nothing accumulates: the capture lives for one build. SCALE: at most `2 × SLOTS`
/// wrappers a batch, a constant. AI resistance (a): a held wrapper is still judged by the pool's door and the fold.
#[allow(clippy::too_many_arguments)]
fn start_slot_build<H: DefiHost>(
    host: &H,
    book: &DefiBook,
    epoch: u64,
    pk: crate::epoch_key::EpochPublicKey,
    orders: Vec<db::DefiOrderTx>,
    claims: Vec<db::DefiClaimTx>,
    books: Vec<([u8; 32], crate::member_witness::MemberWitnessBook)>,
    key: [u8; 32],
    canon: Option<CanonCoverWindow>,
) -> std::sync::mpsc::Receiver<SlotBuild> {
    let chosen: Vec<([u8; 32], Vec<u8>)> = orders
        .iter()
        .map(|o| o.nullifier)
        .chain(claims.iter().map(|c| c.nullifier))
        .filter_map(|nf| host.slot_wrapper(nf).map(|w| (crate::spend_frontier::leaf_to_cm_bytes(nf), w)))
        .collect();
    let (tx, rx) = std::sync::mpsc::channel();
    let book = book.clone();
    let real: Vec<[u64; 8]> = orders.iter().map(|o| o.nullifier).chain(claims.iter().map(|c| c.nullifier)).collect();
    spawn_worker(move || {
        let built = build_slots(&book, epoch, &pk, orders, claims, &books, &key, canon.as_ref()).map(|(parts, mut ws)| {
            ws.extend(chosen);
            say_unwrapped_slots(&parts, &ws, &real);
            (parts, ws)
        });
        // the tick may have dropped the receiver for another batch: nothing is owed then
        tx.send(built).ok();
    });
    rx
}

/// ⛔ S-REASON-DROPPED (lane speed5-tests, 2026-12-09) — A BUILT SLOT WITH NO WRAPPER IN ITS BUILD'S SET says which kind once
/// (fixed text: an order or a claim, a real slot or a cover; never a tag): the publication refuses such a batch
/// (`Node::publish_defi_slots`), so the build that made it is the one to name. Returns how many slots lack one.
fn say_unwrapped_slots(parts: &[db::DefiSlotsTx], ws: &[([u8; 32], Vec<u8>)], real: &[[u64; 8]]) -> usize {
    let mut missing = 0;
    for t in parts {
        let slots = t.orders.iter().map(|o| (o.nullifier, true)).chain(t.claims.iter().map(|c| (c.nullifier, false)));
        for (nf, is_order) in slots {
            let k = crate::spend_frontier::leaf_to_cm_bytes(nf);
            if ws.iter().any(|(x, _)| *x == k) {
                continue;
            }
            missing += 1;
            crate::refusal_said::once(
                "a batch's slot build leaves a slot without its wrapper",
                match (is_order, real.contains(&nf)) {
                    (true, true) => "a real order's wrapper was not captured at selection",
                    (true, false) => "a cover order's wrapper is keyed apart from its published tag",
                    (false, true) => "a real claim's wrapper was not captured at selection",
                    (false, false) => "a cover claim's wrapper is keyed apart from its published tag",
                },
            );
        }
    }
    missing
}

/// How many fold steps past a batch's close every custodian (not only its publisher) publishes the slots.
pub const SLOTS_FALLBACK_STEPS: u64 = 6;
// ⛔ A-F243: a launch batch no slots reached may expire only after every custodian had its window to publish them
const _: () = assert!(db::LAUNCH_UNSLOTTED_STEPS > SLOTS_FALLBACK_STEPS, "a launch batch must outlast the fallback publisher's window");
/// Fold steps before a node pools an unlanded expiry again.
pub const EXPIRE_RESEND_STEPS: u64 = 8;
/// ⭐ A-F299 — fold steps before a custodian pools its unlanded settlement again (the expiry's own interval).
pub const SETTLE_RESEND_STEPS: u64 = EXPIRE_RESEND_STEPS;

/// ⭐ A-F299 (lane speed5-tests, 2026-12-10) — IS A CUSTODY RUN STALE? It is when the book has moved to another batch, or when
/// the book of the same batch is no longer the one the run was begun over (`DefiBook::run_inputs`). BORROWED: a miner's block
/// template is rebuilt when the tip it was built on changes (Bitcoin Core `getblocktemplate`), never published over the old one.
/// MEASURED (netsim `ui-live-coin-swaps`, 55881c2e2, 2026-12-10): fold reorgs re-folded the BTC pool's book under runs of
/// batches 6 and 9 (one re-fold left batch 6 with no slots applied); the runs, kept by batch number alone, published audits of
/// the old book, every node refused them ("a custodian's audit does not verify"), and the pool held until its expiry while the
/// person's SAT never came. The run begun again over the new book is the run every node's door judges.
#[must_use]
pub fn run_stale(run_batch: u64, run_inputs: Option<[u8; 32]>, book: &DefiBook) -> bool {
    run_batch != book.batch || run_inputs != Some(book.run_inputs())
}

/// ⭐ A-F299 — IS A PUBLISHED SETTLEMENT DUE AGAIN at fold step `score`? When the book still stands at the batch it settles
/// `SETTLE_RESEND_STEPS` after it was pooled: a settlement refused at its fold (a reorg ordered it before its slots) or lost from
/// every pool never lands by waiting. BORROWED: a wallet rebroadcasts its unconfirmed transaction (Bitcoin Core
/// `ResendWalletTransactions`); the expiry beside it does the same (`EXPIRE_RESEND_STEPS`). A copy still pooled is refused as
/// known by the pool, so the rule costs one lookup an interval. AI RESISTANT: (a) — every copy meets the same door.
#[must_use]
pub fn settle_resend_due(sent: Option<(u64, u64)>, batch: u64, score: u64) -> bool {
    sent.is_some_and(|(b, at)| b == batch && score >= at.saturating_add(SETTLE_RESEND_STEPS))
}
/// ⛔ A-F243 (lane eco, 2026-12-07): the door name under which the slot publisher says, ONCE a process per cause, why it sits a
/// batch out (`refusal_said::once`, fixed text only). MEASURED why: a SAT/BTC pool sat on its batch for 31 minutes on real nodes
/// (lap12_b) with not one `[defi-lane]` line on any node, because every wait of `slots_due` returned in silence.
const SITS_OUT: &str = "the pool's slot publisher sits a batch out";

/// The most wallet slots a node holds for its custody lane before refusing more (a few batches' worth).
pub const DEFI_INTAKE_MAX: usize = 4 * db::SLOTS;


/// The relayed-message memory's bound.
pub const SEEN_MAX: usize = 1 << 16;

fn pair_key(batch: u64, lo: u32, hi: u32, ss_lo_hi: &[u8; 32], ss_hi_lo: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("MUSD/br15-lane/pair-key/v1");
    h.update(&batch.to_le_bytes()).update(&lo.to_le_bytes()).update(&hi.to_le_bytes()).update(ss_lo_hi).update(ss_hi_lo);
    *h.finalize().as_bytes()
}
fn nonce(batch: u64, from: u32, to: u32, seq: u64) -> Vec<u8> {
    [batch.to_le_bytes().as_slice(), &from.to_le_bytes(), &to.to_le_bytes(), &seq.to_le_bytes()].concat()
}
fn seal_body(k: &[u8; 32], nonce: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut ks = vec![0u8; plain.len()];
    blake3::Hasher::new_keyed(k).update(b"stream").update(nonce).finalize_xof().fill(&mut ks);
    let mut out: Vec<u8> = plain.iter().zip(&ks).map(|(a, b)| a ^ b).collect();
    let tag = blake3::Hasher::new_keyed(k).update(b"tag").update(nonce).update(&out).finalize();
    out.extend_from_slice(&tag.as_bytes()[..TAG]);
    out
}
fn open_body(k: &[u8; 32], nonce: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (body, tag) = sealed.split_at(sealed.len().checked_sub(TAG)?);
    let want = blake3::Hasher::new_keyed(k).update(b"tag").update(nonce).update(body).finalize();
    if want.as_bytes()[..TAG] != *tag {
        return None;
    }
    let mut ks = vec![0u8; body.len()];
    blake3::Hasher::new_keyed(k).update(b"stream").update(nonce).finalize_xof().fill(&mut ks);
    Some(body.iter().zip(&ks).map(|(a, b)| a ^ b).collect())
}
fn words(v: &[F255]) -> Vec<u8> {
    v.iter().flat_map(|f| f.0.iter().flat_map(|w| w.to_le_bytes())).collect()
}
fn unwords(b: &[u8]) -> Option<Vec<F255>> {
    if b.len() % 32 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 32);
    for c in b.chunks_exact(32) {
        let mut w = [0u64; 4];
        for (k, x) in w.iter_mut().enumerate() {
            *x = u64::from_le_bytes(c[8 * k..8 * k + 8].try_into().ok()?);
        }
        out.push(F255(w));
    }
    Some(out)
}
fn confirm_tag(k: &[u8; 32], batch: u64, from: u32, to: u32) -> [u8; TAG] {
    let h = blake3::Hasher::new_keyed(k).update(b"confirm").update(&nonce(batch, from, to, 0)).finalize();
    core::array::from_fn(|i| h.as_bytes()[i])
}
fn ack_tag(k: &[u8; 32], batch: u64, from: u32, to: u32, next: u64) -> [u8; TAG] {
    let h = blake3::Hasher::new_keyed(k).update(b"ack").update(&nonce(batch, from, to, next)).finalize();
    core::array::from_fn(|i| h.as_bytes()[i])
}
fn part_tag(k: &[u8; 32], batch: u64, from: u32, part: &[u8]) -> [u8; TAG] {
    let h = blake3::Hasher::new_keyed(k).update(b"part").update(&batch.to_le_bytes()).update(&from.to_le_bytes()).update(part).finalize();
    core::array::from_fn(|i| h.as_bytes()[i])
}

impl DefiLane {
    /// The lane of a custody node whose custody KEM pair is `kem`, keeping its file at `path` (`None`: nothing persisted —
    /// a test's lane).
    #[must_use]
    pub fn new(path: Option<std::path::PathBuf>, kem: Option<(Vec<u8>, Vec<u8>)>) -> Self {
        let file = match path.as_ref().map(|p| crate::keystore::read_key_file(p)) {
            // ONE object, ONE encoding (chain_object::decode_exact): a file with a tolerated tail is not this file
            Some(Ok(b)) => match crate::chain_object::decode_exact::<CustodyFile>(&b) {
                Some(f) => f,
                None => {
                    eprintln!("[defi-lane] ⛔ the custodian's file does not decode exactly; it recaptures from the launch and sits out until its state is the chain's");
                    CustodyFile::default()
                }
            },
            _ => CustodyFile::default(),
        };
        // ⛔ A-F313: the undo ring from its sibling file (an unreadable or absent one is an empty ring: the `prev` stays)
        let undo = path
            .as_ref()
            .and_then(|p| crate::keystore::read_key_file(&undo_path(p)).ok())
            .and_then(|b| crate::chain_object::decode_exact::<Vec<CustodianState>>(&b))
            .map(|mut u| {
                u.truncate(UNDO_KEEP);
                u
            })
            .unwrap_or_default();
        DefiLane {
            pair: 0,
            path,
            file,
            undo,
            kem,
            me_index: None,
            run: None,
            early_hello: BTreeMap::new(),
            early: Vec::new(),
            seen: std::collections::HashSet::new(),
            departed: 0,
            handover_open_sent: None,
            handover_deal_sent: None,
            handover_accept_sent: None,
            pending_orders: Vec::new(),
            pending_claims: Vec::new(),
            slots_sent: None,
            slots_out: None,
            slot_job: None,
            share_job: None,
            share_sent: None,
            wrapper_relay: Vec::new(),
            expire_sent: None,
            run_inputs: None,
            settle_sent: None,
            said: None,
            epoch_lines: Vec::new(),
            epoch_run_stopped: false,
            epoch_retry_at: 0,
        }
    }
    /// ⭐ Earn step 3 — this custodian's shares of its pair's closed window and their salt (`None` until it holds state).
    #[must_use]
    pub fn close_lines(&self) -> Option<([Word; ba::CLOSE_LINES], [Fa4; 4])> {
        self.file.me.as_ref().map(|s| (s.close, s.close_salt))
    }
    /// ⭐ Earn step 3 — every pair's closed-window shares of this custodian (pair order), from each pair's lane: pair 0's lane
    /// runs the EarnEpoch over them. Set by the runtime before each tick.
    pub fn set_epoch_lines(&mut self, lines: Vec<Option<([Word; ba::CLOSE_LINES], [Fa4; 4])>>) {
        self.epoch_lines = lines;
    }
    /// The lane of THIS node (its custody KEM pair, its file beside the custody book).
    #[must_use]
    pub fn for_node(pair: u8) -> Self {
        let path = crate::persist::state_dir().join(format!("defi-custody-{}-{pair}.bin", crate::persist::serving_port()));
        let mut l = Self::new(Some(path), crate::bridge::node_own_custody_kem());
        l.pair = pair;
        l
    }
    /// ⭐ Earn step 3 — THIS node's EarnEpoch lane (index `PAIRS`): its custody KEM pair, no file (it holds no batch state;
    /// every input is pair lanes' closed-window shares, handed over each tick by [`DefiLane::set_epoch_lines`]).
    #[must_use]
    pub fn for_epoch() -> Self {
        let mut l = Self::new(None, crate::bridge::node_own_custody_kem());
        l.pair = db::PAIRS;
        l
    }
    /// Test builds: a lane holding `me` already (a launch's captured state).
    #[cfg(test)]
    pub fn with_state(kem: (Vec<u8>, Vec<u8>), me: CustodianState) -> Self {
        let mut l = Self::new(None, Some(kem));
        l.file.me = Some(me);
        l
    }
    fn save(&self) {
        let Some(p) = self.path.as_ref() else { return };
        match postcard::to_allocvec(&self.file) {
            Ok(bytes) => {
                if let Err(e) = crate::keystore::write_key_file(p, &bytes) {
                    eprintln!("[defi-lane] ⛔ the custodian's file did not persist: {e}");
                }
            }
            Err(e) => eprintln!("[defi-lane] ⛔ the custodian's file did not encode: {e}"),
        }
        // ⛔ A-F313: and its undo ring, in its sibling file (written with the same key-file protection: it holds pool shares)
        match postcard::to_allocvec(&self.undo) {
            Ok(bytes) => {
                if let Err(e) = crate::keystore::write_key_file(&undo_path(p), &bytes) {
                    eprintln!("[defi-lane] ⛔ the custodian's undo file did not persist: {e}");
                }
            }
            Err(e) => eprintln!("[defi-lane] ⛔ the custodian's undo file did not encode: {e}"),
        }
    }

    /// ⭐ THE HANDOVER ROLE (spec §18.11), every tick before the batch's: open a handover when the bonded custody set differs
    /// from the roster; as an old custodian, deal (once); as a new one, capture the sub-shares the dealings carried, accept
    /// once every old custodian has dealt, and adopt the new state when the chain switches.
    fn handover_tick<H: DefiHost>(&mut self, host: &mut H, book: &DefiBook) {
        let Some((ek, dk)) = self.kem.clone() else { return };
        let me_old = book.eks.iter().position(|k| *k == ek);
        // adopt: the chain switched to a roster holding this custodian's acceptance
        if let (Some(i), Some(next)) = (me_old, self.file.handover_next.as_ref()) {
            if book.handover.is_none() && next.is_the_books(book, i) {
                if let Some(next) = self.file.handover_next.take() {
                    self.file.adopt(&mut self.undo, next);
                }
                self.file.handover_subs.clear();
                self.save();
            }
        }
        let Some(h) = book.handover.as_ref() else {
            let bonded = host.bonded_custody();
            if me_old.is_some() && book.is_open() && !bonded.is_empty() && bonded != book.eks && self.handover_open_sent != Some(book.batch) {
                let t = crate::defi_handover::DefiHandoverTx::Open { pair: book.pair, batch: book.batch, new_eks: bonded };
                if host.publish_handover(&t) {
                    self.handover_open_sent = Some(book.batch);
                }
            }
            return;
        };
        if !h.frozen {
            return;
        }
        // as an old custodian: deal once
        if let (Some(i), Some(me)) = (me_old, self.file.me.as_ref()) {
            if h.subs.get(i).is_some_and(Option::is_none) && self.handover_deal_sent != Some(book.batch) {
                let key = dcu::custody_entropy().unwrap_or([0; 32]);
                if let Some(t) = crate::defi_handover::deal(book, me, u32::try_from(i).unwrap_or(u32::MAX), &key) {
                    if host.publish_handover(&t) {
                        self.handover_deal_sent = Some(book.batch);
                    }
                }
            }
        }
        // as a new custodian: accept once every old custodian has dealt and every sub-share is captured
        let Some(j) = h.new_eks.iter().position(|k| *k == ek) else { return };
        let _ = &dk;
        if h.dealt() && h.accepts.get(j).is_some_and(Option::is_none) && self.handover_accept_sent != Some(book.batch) {
            let mut subs: Vec<dcu::SubShare> = Vec::with_capacity(book.roster.len());
            for i in 0..book.roster.len() {
                match self.file.handover_subs.iter().find(|(f, _)| *f as usize == i) {
                    Some((_, st)) => subs.push(st.clone()),
                    None => return,
                }
            }
            let key = dcu::custody_entropy().unwrap_or([0; 32]);
            if let Some((t, next)) = crate::defi_handover::accept(book, u32::try_from(j).unwrap_or(u32::MAX), &subs, &key) {
                if host.publish_handover(&t) {
                    self.handover_accept_sent = Some(book.batch);
                    self.file.handover_next = Some(next);
                    self.save();
                }
            }
        }
    }

    /// ⭐ ONE TICK: take the blocks' events, start or advance this batch's run, return the gossip to send.
    pub fn tick<H: DefiHost>(&mut self, host: &mut H, now_ms: u64) -> Vec<DefiMpcMsg> {
        // ⭐ Earn step 3 — the EarnEpoch lane (index `PAIRS`) runs only the window's raise
        if self.pair == db::PAIRS {
            return self.epoch_tick(host, now_ms);
        }
        let book = host.book();
        let events = host.drain_defi_events();
        self.handover_capture(&events, &book);
        self.handover_tick(host, &book);
        // ⭐ A BATCH NO SETTLEMENT REACHED NEVER HOLDS THE POOL. One stopped custody run left a pool on its batch for good: the expiry door existed and nothing ever published to it (MEASURED 2026-11-05 on real nodes: the Monero pool on batch 3 at fold step 889, its window closed at 247, while the Bitcoin pool reached batch 25). Every node publishes it once the window passes, and again if it did not land; the fold takes one and refuses the rest.
        if book.is_open() && book.batch_expired(host.score(), host.chain_ms()) {
            let score = host.score();
            let due = self.expire_sent.map_or(true, |(b, at)| b != book.batch || score >= at.saturating_add(EXPIRE_RESEND_STEPS));
            if due {
                let leaves = book.orders.iter().map(|o| db::refund_leaf(&o.amount_commit, &o.limit_commit)).collect();
                if host.publish_expire(&db::DefiExpireTx { pair: book.pair, batch: book.batch, leaves }) {
                    self.expire_sent = Some((book.batch, score));
                }
            }
        }
        // ⭐ §18.12: this node's wallet's slots go to every custodian (this one included)
        let mut gossip: Vec<DefiMpcMsg> = Vec::new();
        for (claim, body) in host.drain_intake() {
            let m = DefiMpcMsg::Submit { claim, body };
            self.take_submission(&m);
            gossip.push(m);
        }
        if book.frozen() {
            // ⛔ A-F243: every wait of the slot publisher says once why it sits a batch out (fixed text: no order, amount or owner)
            crate::refusal_said::once(SITS_OUT, "the pool is frozen for a custody handover");
            return gossip;
        }
        if let Some((parts, ws)) = self.slots_due(host, &book) {
            // A-F114: the covers' wrappers are held first, so the slots' publication finds every slot's (`publish_defi_slots`)
            host.hold_wrappers(ws.clone());
            // every part, each its own transaction (spec §18.12); the batch is this custodian's once all of them pooled
            if parts.iter().fold(true, |ok, t| host.publish_slots(t) == SlotsPooled::Taken && ok) {
                self.slots_sent = Some(book.batch);
                self.slots_out = Some(SlotsOut { batch: book.batch, at: host.score(), parts, ws });
            } else {
                crate::refusal_said::once(SITS_OUT, "a slots part was not taken by this node's pool (published again next tick)");
            }
        }
        self.keep_slots(host, &book);
        let ek = self.kem.as_ref().map(|k| k.0.clone());
        let have_kem = ek.is_some();
        self.me_index = ek.and_then(|ek| book.eks.iter().position(|k| *k == ek)).and_then(|i| u32::try_from(i).ok()).filter(|_| book.is_open());
        let Some(me) = self.me_index else {
            if book.is_open() {
                crate::refusal_said::once(
                    SITS_OUT,
                    if have_kem { "this node's custody key is not among the book's custodians" } else { "this node holds no custody key" },
                );
            }
            return gossip;
        };
        if crate::canon_chain::canon_live() {
            self.cover_share_tick(host, &book, me, &mut gossip);
        }
        self.absorb(events, &book, me);
        let mut out = gossip;
        self.say_standing(&book, me);
        let Some(state) = self.file.me.clone() else { return out };
        if !state.is_the_books(&book, me as usize) {
            // this custodian's shares are not the chain's (its pending state not yet applied, or lost): it sits out
            return out;
        }
        self.keep_run(&book, me, host.score());
        if !self.drive(host, &book, me, Some(state), now_ms, &mut out) {
            return out;
        }
        if let Some(t) = self.settlement(&book) {
            // ⭐ spec §18.11: a settlement past one transaction travels as chunks — every chunk but the last at once, the last
            // (the one that closes the batch and carries its leaves) once this node's book holds all the others
            let Some(mut chunks) = t.chunks(SETTLE_CHUNK_BYTES) else {
                eprintln!("[defi-lane] ⛔ batch {}: one custodian's part does not fit a transaction (the batch expires and refunds)", t.batch);
                return out;
            };
            let last = chunks.pop();
            let chunks_out = self.run.as_ref().is_some_and(|r| r.chunks_out);
            if !chunks_out && chunks.iter().all(|c| host.publish_settle(c)) {
                if let Some(r) = self.run.as_mut() {
                    r.chunks_out = true;
                }
            }
            if let Some(last) = last {
                let header = last.header();
                let held = (0..last.first as usize).all(|k| book.pending.get(k).and_then(Option::as_ref).is_some_and(|h| h.header == header));
                if held && self.run.as_ref().is_some_and(|r| r.chunks_out || last.first == 0) && host.publish_settle(&last) {
                    if let Some(r) = self.run.as_mut() {
                        r.published = true;
                    }
                }
            }
        }
        out
    }

    /// ⭐ THE RUN'S DRIVE, a batch's or an EarnEpoch's alike: what arrived early, the handshake (re-sent until every peer
    /// confirmed), the engine's start, the confirmations a peer lost, and the pump. `false` while the handshake waits (the
    /// caller publishes nothing yet).
    fn drive<H: DefiHost>(&mut self, host: &H, book: &DefiBook, me: u32, state: Option<CustodianState>, now_ms: u64, out: &mut Vec<DefiMpcMsg>) -> bool {
        let need = book.roster.len().saturating_sub(1);
        if self.run.is_some() && !self.early.is_empty() {
            // replay what arrived before it could be placed (a confirmation before its handshake, engine messages before the
            // engine started); what still cannot be placed is kept again
            for m in std::mem::take(&mut self.early) {
                self.on_msg(&m);
            }
        }
        let Some(run) = self.run.as_mut() else { return false };
        if run.keys.len() < need || !run.started {
            let resend = run.hello_sent_ms == 0 || now_ms.saturating_sub(run.hello_sent_ms) >= HELLO_RESEND_MS;
            if resend {
                run.hello_sent_ms = now_ms.max(1);
                out.push(DefiMpcMsg::Hello { batch: run.batch, from: me, cts: run.cts.clone(), copy: run.copies });
                run.copies = run.copies.wrapping_add(1);
            }
            for (j, cs) in run.cand.iter_mut() {
                for (k, sent) in cs.iter_mut() {
                    if !*sent || resend {
                        *sent = true;
                        out.push(DefiMpcMsg::Confirm { batch: run.batch, from: me, to: *j, tag: confirm_tag(k, run.batch, me, *j) });
                    }
                }
            }
            if run.keys.len() < need {
                return false;
            }
            self.start_engine(host, book, me, state);
            for m in std::mem::take(&mut self.early) {
                self.on_msg(&m);
            }
        }
        // a peer still handshaking after this custodian confirmed its key lost that confirmation: send it again
        if let Some(run) = self.run.as_mut() {
            for (j, (due, last)) in run.reconfirm.iter_mut() {
                let Some(k) = run.keys.get(j) else { continue };
                if *due && now_ms.saturating_sub(*last) >= HELLO_RESEND_MS {
                    *due = false;
                    *last = now_ms;
                    out.push(DefiMpcMsg::Confirm { batch: run.batch, from: me, to: *j, tag: confirm_tag(k, run.batch, me, *j) });
                }
            }
        }
        out.extend(self.pump(me, now_ms));
        true
    }

    /// ⭐⭐ EARN STEP 3 — THE EARNEPOCH LANE's tick (lane index `PAIRS`: its own run slot, so an EarnEpoch never waits on a
    /// pair's batch run, nor a batch on it): once every pair's book has closed a window past the common raise
    /// ([`epoch_due`]), this custodian (by its key's place in the roster) runs [`dcu::run_epoch_party`] with the others over
    /// every pair's closed lines the runtime handed it ([`DefiLane::set_epoch_lines`]), and publishes the EarnEpoch — its
    /// non-closing chunks at once, the closing one once pair 0's book holds the others. A run whose raise folded (or whose
    /// window another custody set raised) is dropped. Nothing here moves state: the fold applies the object.
    /// SAFE AT SCALE: one run per window; its messages and rounds are the rate's fixed search, whatever the users.
    fn epoch_tick<H: DefiHost>(&mut self, host: &mut H, now_ms: u64) -> Vec<DefiMpcMsg> {
        let books = host.books();
        let mut out = Vec::new();
        let Some(b0) = books.first().cloned() else { return out };
        let ek = self.kem.as_ref().map(|k| k.0.clone());
        self.me_index = ek.and_then(|ek| b0.eks.iter().position(|k| *k == ek)).and_then(|i| u32::try_from(i).ok()).filter(|_| b0.is_open());
        let Some(me) = self.me_index else { return out };
        let due = epoch_due(&books);
        if self.run.as_ref().is_some_and(|r| r.epoch != due) {
            self.run = None;
        }
        // ⛔ A-F316: a stopped run is dropped, and the raise begins again no sooner than one resend interval later
        if std::mem::take(&mut self.epoch_run_stopped) {
            self.run = None;
            self.epoch_retry_at = host.score().saturating_add(EXPIRE_RESEND_STEPS);
        }
        if self.run.is_none() && host.score() < self.epoch_retry_at {
            return out;
        }
        let lines_held = self.epoch_lines.len() == books.len() && self.epoch_lines.iter().all(Option::is_some);
        if self.run.is_none() {
            match due {
                Some(raise) if lines_held => self.begin_epoch(&b0, me, raise),
                // ⭐ A-F312: a raise that does not start names what it waits on, once per cause (fixed text: a pair number and
                // a public counter's name). DIGITAL-CASH-PRIVACY-REVIEWED: public book counters only; no order, amount or owner.
                Some(_) => {
                    crate::refusal_said::once(EPOCH_WAIT, "this custodian does not hold every pair's closed-window lines");
                    return out;
                }
                None => {
                    if let Some(why) = db::epoch_wait_reason(&books) {
                        crate::refusal_said::once(EPOCH_WAIT, why);
                    }
                    return out;
                }
            }
        }
        // the engine takes no batch state: the closed lines ride `epoch_lines`
        if !self.drive(host, &b0, me, None, now_ms, &mut out) {
            return out;
        }
        if let Some(t) = self.earn_epoch(b0.roster.len()) {
            let Some(mut chunks) = t.chunks(SETTLE_CHUNK_BYTES) else {
                eprintln!("[defi-lane] ⛔ EarnEpoch {}: one custodian's part does not fit a transaction (the window waits for the next run)", t.raise);
                return out;
            };
            let last = chunks.pop();
            let chunks_out = self.run.as_ref().is_some_and(|r| r.chunks_out);
            if !chunks_out && chunks.iter().all(|c| host.publish_epoch(c)) {
                if let Some(r) = self.run.as_mut() {
                    r.chunks_out = true;
                }
            }
            if let Some(last) = last {
                let header = last.header();
                // CHAIN-CARRIES-REVIEWED: pair 0's book state, filled only by the folded chunks the blocks carried
                let held = (0..last.first as usize).all(|k| b0.epoch_pending.get(k).and_then(Option::as_ref).is_some_and(|h| h.header == header));
                if held && self.run.as_ref().is_some_and(|r| r.chunks_out || last.first == 0) && host.publish_epoch(&last) {
                    if let Some(r) = self.run.as_mut() {
                        r.published = true;
                    }
                }
            }
        }
        out
    }

    /// As a new custodian of an open handover: capture this custodian's sub-share from each dealing the blocks carried (opened
    /// with its own key, checked against the dealing's commitment) — a witness captured at arrival (AGENTS.md §6).
    fn handover_capture(&mut self, events: &[DefiEvent], book: &DefiBook) {
        let (Some((ek, dk)), Some(h)) = (self.kem.as_ref(), book.handover.as_ref()) else { return };
        let Some(j) = h.new_eks.iter().position(|k| k == ek) else { return };
        let mut dirty = false;
        for ev in events {
            if let DefiEvent::HandoverDeal { batch, from, sealed } = ev {
                let Some(subs) = h.subs.get(*from as usize).and_then(Option::as_ref) else { continue };
                let probe = crate::defi_handover::DefiHandoverTx::Deal { pair: self.pair, batch: *batch, from: *from, subs: subs.clone(), sealed: sealed.clone(), proof: Vec::new() };
                if let Some(st) = crate::defi_handover::capture(dk, j, &probe) {
                    if !self.file.handover_subs.iter().any(|(f, _)| f == from) {
                        self.file.handover_subs.push((*from, st));
                        dirty = true;
                    }
                }
            }
        }
        if dirty {
            self.save();
        }
    }

    fn absorb(&mut self, events: Vec<DefiEvent>, book: &DefiBook, me: u32) {
        let mut dirty = false;
        // ⭐⭐ THE CHAIN'S BOOK DECIDES WHICH BATCH IS OPEN; THE FILE ONLY CACHES IT (S1c, lane livediag 2026-11-28; docs/NATIVE-ASSETS-
        // CEX-OBSOLETE-DEEP-AUDIT-20261128.md N15). The batch-monotone rule below ("an event for a batch this file has moved past is a
        // replay") holds only while the file and the book count batches of ONE chain. MEASURED on the live testnet origin
        // (~/.monerousd-v2/node.err.log, 2026-11-28): "[defi-lane] ⛔ batch 43: this custodian holds no share of 8 of the book's orders —
        // its file names batch 102 (0 filed)" — a file left by an earlier chain at batch 102 made every order of this chain's batches
        // 1..101 a "replay", so the founding custodian captured no share, and every SAT batch expired and refunded: the SAT market
        // could never settle. The book's batch only rises on one chain, so a file AHEAD of it caches another history: it is reset to
        // the book's open batch (the orders it holds are another chain's) and the chain's own events fill it from here. What a reset
        // costs: the orders of the batch open at that moment are not held by this custodian (they refund as the complaint set, no value
        // moves); every later batch is captured. Long-term: nothing accumulates, a regenesis or restored folder heals at its first tick.
        if self.file.batch > book.batch {
            eprintln!(
                "[defi-lane] ⛔ pair {}: this custodian's file names batch {} but the chain's book is at batch {} — a cache of another \
                 history; it follows the chain's book from batch {} (that batch's orders refund; every later batch settles)",
                self.pair, self.file.batch, book.batch, book.batch
            );
            self.file.batch = book.batch;
            self.file.orders.clear();
            self.file.queued.clear();
            self.file.follow_book(&mut self.undo, book, me as usize);
            self.file.next = None;
            dirty = true;
        }
        if self.file.me.is_none() {
            // the genesis launch: this custodian's pool shares, sealed to its key in the canonical bytes
            let launch = crate::defi_launch::canonical_bytes().and_then(|b| crate::defi_launch::DefiLaunch::decode(&b));
            if self.pair >= crate::defi_launch::LAUNCH_PAIRS && self.pair < db::PAIRS {
                // B3-POOL: a pair that opened EMPTY holds this custodian's share as the public zero under its public salt, taken
                // only when the chain's book commits to exactly that (a book a provider or a settlement has moved is not empty)
                let st = crate::defi_custody::CustodianState::empty_pool(self.pair, me as usize);
                if book.pool_commits.get(me as usize) == Some(&st.commit()) {
                    self.file.adopt(&mut self.undo, st);
                    dirty = true;
                }
            } else if let (Some(l), Some((_, dk))) = (launch, self.kem.as_ref()) {
                if let Some(st) = l.capture(dk, self.pair, me as usize) {
                    self.file.adopt(&mut self.undo, st);
                    dirty = true;
                }
            }
        }
        for ev in events {
            match ev {
                // ⭐⭐ THE FILE IS A CACHE OF WHAT THE CHAIN SAID, SO A REPEAT OF IT CHANGES NOTHING. A fold re-applies the objects a
                // re-fold walks again, and every re-application pushes its event again (`defi_batch` fold door), so the same
                // `Closed` and `Order` arrive more than once and in a new order. MEASURED 2026-11-09 (launch_trade.py round 18, real
                // nodes): the XMR buy's order reached batch 9's book, a re-fold of two records on one custodian replayed batch 8's
                // close, that custodian started batch 9 holding no share of the order, both custodians named it in the complaint set,
                // and 1 XMR came back refunded. Applied as an idempotent, batch-monotone log (BORROWED: an event-sourced consumer
                // applying each fact once by its key — Kafka's idempotent consumer, Ethereum's STF over a replayed block): an event
                // for a batch this file has moved past is a replay and is ignored; an order already filed is matched by its own
                // sealed bytes, never appended twice, and a re-fold that renumbered it moves its index.
                DefiEvent::Order { batch, index, epoch, epoch_ct, sealed } => {
                    let Some(mine) = sealed.get(me as usize) else { continue };
                    if batch < self.file.batch {
                        continue;
                    }
                    if batch > self.file.batch + 1 {
                        // this file missed a close (its lane was down): the batch the chain names is the open one
                        self.file.batch = batch;
                        self.file.orders.clear();
                        self.file.queued.clear();
                    }
                    // an order of the next batch is queued while this one clears (spec §18.11)
                    let list = if batch == self.file.batch + 1 { &mut self.file.queued } else { &mut self.file.orders };
                    dirty |= file_order(list, (index, epoch, epoch_ct, mine.clone()));
                }
                DefiEvent::HandoverDeal { .. } => {}
                DefiEvent::Closed { batch } => {
                    if batch < self.file.batch {
                        // a replay of a close this file already applied: its orders were moved on then
                        continue;
                    }
                    self.file.follow_book(&mut self.undo, book, me as usize);
                    self.file.next = None;
                    if batch == self.file.batch {
                        self.file.orders = std::mem::take(&mut self.file.queued);
                    } else {
                        // a close of a batch past this file's (a missed close): nothing it holds is the next batch's
                        self.file.orders.clear();
                        self.file.queued.clear();
                    }
                    self.file.batch = batch + 1;
                    dirty = true;
                }
            }
        }
        // ⭐ A-F301 (lane speed5-tests, 2026-12-10): THE BOOK DECIDES EVERY TICK, NOT ONLY AT A NEW CLOSE. A re-fold can bring the
        // same batch's close with ANOTHER settlement (a reorg in one tick: the replayed close is skipped above), so whenever the
        // shares this custodian holds are not the book's, the one decider (`follow_book`) is asked again over the states the file
        // holds. MEASURED netsim `ui-live-coin-swaps` 8b5620433: run A settled batch 8, run B of batch 8 finished after the close
        // (next = B), a reorg re-folded batch 8 with B's settlement, and both pairs sat out every batch from 9 on, silently.
        if self.file.me.as_ref().is_some_and(|s| !s.is_the_books(book, me as usize)) && self.file.follow_book(&mut self.undo, book, me as usize) {
            dirty = true;
        }
        if dirty {
            self.save();
        }
    }

    /// ⭐ A-F303 (lane speed5-tests, 2026-12-10) — THE OPEN BATCH'S SLOTS STAY POOLED UNTIL THE BOOK HOLDS THEM. A fold re-order can
    /// take a batch's applied slots back off the chain, and no pool returns them (the block that carried them was judged applied
    /// and left the held set), while `slots_sent` keeps this publisher from building them again. MEASURED netsim
    /// `ui-live-coin-swaps` 0ece17170: batch 9 of both pairs slotted, a reorg of 42 records left slot parts 0b0000, and the pairs
    /// stood there for the rest of the run, the BTC→SAT claim waiting on a 45-minute expiry. BORROWED: Bitcoin Core's wallet
    /// rebroadcast (`ResendWalletTransactions`), the lane's own A-F299 settlement resend: every part the book has not applied
    /// `SLOTS_RESEND_STEPS` after it was pooled is pooled again, BYTE FOR BYTE (the same ids, so two builds' parts never mix in one
    /// batch; a part still pooled is the pool's `AlreadyKnown`, one the chain applied is not sent).
    /// §9.6: (1)–(2) a re-pooled part is the same object every node's slots door judges again; (3) it creates nothing (its
    /// nullifiers are refused by the spent set if the first copy applied); (4) replay: the book's part bits and the spent set;
    /// (5) bounded: one batch's parts, at most once per `SLOTS_RESEND_STEPS`, until the batch moves (at worst its expiry);
    /// (6) parity with the settlement's and the expiry's resend; (7) constant in the bonded set and height; (8) (b) code.
    /// After a year of reorgs and restarts: one batch's parts held at most; a restart forgets them (`slots_due` builds anew).
    fn keep_slots<H: DefiHost>(&mut self, host: &mut H, book: &DefiBook) {
        let score = host.score();
        // only a book PAST the kept batch drops its parts: a re-fold that rewinds the book to an earlier batch returns to this one
        // (MEASURED netsim 0e2679660: batch 8 → 7 → 8, its parts dropped at the rewind, nothing sent them again)
        if self.slots_out.as_ref().is_some_and(|o| o.batch < book.batch) {
            self.slots_out = None;
        }
        let Some(o) = self.slots_out.as_mut().filter(|o| slots_resend_due(o.batch, o.at, book, score)) else { return };
        host.hold_wrappers(o.ws.clone());
        let (sent, stale) = pool_missing_parts(host, &o.parts, book);
        o.at = score;
        let batch = o.batch;
        // DIGITAL-CASH-PRIVACY-REVIEWED: a public batch number and counts; no order, claim, nullifier or amount
        eprintln!(
            "[defi-lane] batch {batch}: its slots are not all on the chain {SLOTS_RESEND_STEPS} fold steps after they were pooled (a re-fold \
             took them off): {sent} part(s) pooled again"
        );
        self.drop_stale_build(book, batch, stale);
    }

    /// ⛔ A-F308 (lane speed5-tests, 2026-12-10) — A KEPT BUILD WHOSE WRAPPERS WENT STALE IS BUILT AGAIN. The kept parts carry the
    /// absence wrappers proven when the batch opened; once their spend epoch closes (a re-fold held them off past it) the pool
    /// refuses every resend, and `slots_sent` kept `slots_due` from building the batch again: the pool stood on that batch for
    /// good (MEASURED netsim ui-live-coin-swaps 34ffd2171: pair 0's Earn batch 7, "0 part(s) pooled again" ×48 to the run's end).
    /// BORROWED: a transaction whose anchor went stale is rebuilt by its maker (Zcash). Only a batch the book has applied NO part
    /// of is rebuilt, so two builds' parts never mix in one batch; a part-applied batch keeps the byte-for-byte rule (at worst its
    /// expiry refunds it). The stale parts are in no pool (refused there), so the rebuild's slots meet no pooled copy.
    /// After a year of reorgs and restarts: nothing is kept; one rebuild per `SLOTS_RESEND_STEPS` at most, until the batch moves.
    fn drop_stale_build(&mut self, book: &DefiBook, batch: u64, stale: usize) {
        if stale == 0 || book.batch != batch || book.slot_parts != 0 {
            return;
        }
        // DIGITAL-CASH-PRIVACY-REVIEWED: a public batch number; no order, claim, nullifier or amount
        eprintln!("[defi-lane] batch {batch}: its kept slots' wrappers are stale and no part applied — the slots are built again with fresh wrappers");
        self.slots_out = None;
        if self.slots_sent == Some(batch) {
            self.slots_sent = None;
        }
    }

    /// This custodian's standing on the open batch, said once each time it changes; returns it.
    fn say_standing(&mut self, book: &DefiBook, me: u32) -> LaneStanding {
        let now = LaneStanding {
            batch: book.batch,
            slotted: book.slotted,
            slot_parts: book.slot_parts,
            shares_are_the_books: self.file.me.as_ref().is_some_and(|s| s.is_the_books(book, me as usize)),
            slots_sent: self.slots_sent == Some(book.batch),
            run: self.run.as_ref().is_some_and(|r| r.epoch.is_none()),
            published: self.run.as_ref().is_some_and(|r| r.published),
        };
        if self.said != Some(now) {
            eprintln!("{}", now.line(self.pair));
            self.said = Some(now);
        }
        now
    }

    fn begin(&mut self, book: &DefiBook, me: u32) {
        self.begin_run(book, me, book.batch, None);
    }

    /// ⭐ A-F299 — THE BATCH RUN THIS CUSTODIAN KEEPS, decided here alone each tick (`score` = the fold step): a run over a book
    /// the chain no longer holds is dropped ([`run_stale`]); a run starts once the open batch's slots have applied (spec §18.12:
    /// the slots ARE the batch's orders) and remembers the book it was begun over; a published settlement the book still waits
    /// on is pooled again ([`settle_resend_due`]), only its closing chunk when the book already holds a part of it.
    /// After a year of reorgs and restarts: at most one run and two stamps; nothing accumulates, and the book decides.
    fn keep_run(&mut self, book: &DefiBook, me: u32, score: u64) {
        if self.run.as_ref().is_some_and(|r| run_stale(r.batch, self.run_inputs, book)) {
            self.run = None;
            self.run_inputs = None;
        }
        if self.run.is_none() && book.slotted {
            self.begin(book, me);
            self.run_inputs = Some(book.run_inputs());
        }
        let Some(r) = self.run.as_mut().filter(|r| r.published) else { return };
        if self.settle_sent.is_none_or(|(b, _)| b != r.batch) {
            self.settle_sent = Some((r.batch, score));
        } else if settle_resend_due(self.settle_sent, r.batch, score) {
            r.published = false;
            r.chunks_out = book.pending.iter().any(Option::is_some);
            self.settle_sent = None;
        }
    }

    /// ⭐ Earn step 3 — pair 0's lane begins the EarnEpoch completing raise `raise` (run id [`epoch_run_id`]): the same
    /// handshake, links and engine messages as a batch's run, over its own keys.
    fn begin_epoch(&mut self, book: &DefiBook, me: u32, raise: u64) {
        self.begin_run(book, me, epoch_run_id(raise), Some(raise));
    }

    fn begin_run(&mut self, book: &DefiBook, me: u32, run_id: u64, epoch: Option<u64>) {
        let mut ss_to = BTreeMap::new();
        let mut cts = Vec::new();
        for (j, ek) in book.eks.iter().enumerate() {
            let j = j as u32;
            if j == me {
                continue;
            }
            let Some((ss, ct)) = crate::pqkem::encapsulate(ek) else { return };
            let Ok(ss) = <[u8; 32]>::try_from(ss.as_slice()) else { return };
            ss_to.insert(j, ss);
            cts.push((j, ct));
        }
        self.run = Some(Run {
            batch: run_id,
            ss_to,
            cts,
            hello_sent_ms: 0,
            cand: BTreeMap::new(),
            keys: BTreeMap::new(),
            reconfirm: BTreeMap::new(),
            started: false,
            out_rx: None,
            in_tx: BTreeMap::new(),
            next_in: BTreeMap::new(),
            held_in: BTreeMap::new(),
            seq_out: BTreeMap::new(),
            unacked: BTreeMap::new(),
            my_part: None,
            timer_ms: None,
            rto: Rto::new(),
            copies: 0,
            ack_due: false,
            result: None,
            parts: BTreeMap::new(),
            agreed: None,
            epoch,
            eparts: BTreeMap::new(),
            eagreed: None,
            published: false,
            door: None,
            chunks_out: false,
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            started_ms: 0,
            placed: 0,
            sent_first: (0, 0),
            sent_again: (0, 0),
            part_sent: (0, 0),
            sent_other: (0, 0),
            queue_wait: (0, 0),
            rtt: (0, 0),
            heard: (0, 0, 0),
        });
        let early: Vec<((u64, u32), Vec<u8>)> = std::mem::take(&mut self.early_hello).into_iter().collect();
        for ((b, from), ct) in early {
            if b == run_id {
                self.accept_hello(me, from, &ct);
            }
        }
    }

    fn accept_hello(&mut self, me: u32, from: u32, ct: &[u8]) {
        let (Some(run), Some((_, dk))) = (self.run.as_mut(), self.kem.as_ref()) else { return };
        let Some(ss_from) = crate::pqkem::decapsulate(ct, dk).and_then(|s| <[u8; 32]>::try_from(s.as_slice()).ok()) else { return };
        let Some(ss_mine) = run.ss_to.get(&from) else { return };
        let k = if me < from { pair_key(run.batch, me, from, ss_mine, &ss_from) } else { pair_key(run.batch, from, me, &ss_from, ss_mine) };
        // a CANDIDATE: the peer's confirmation under it fixes it (a forger's candidate is never confirmed)
        let c = run.cand.entry(from).or_default();
        if !c.iter().any(|(x, _)| *x == k) && c.len() < MAX_CANDIDATES {
            c.push((k, false));
        }
    }

    fn start_engine<H: DefiHost>(&mut self, host: &H, book: &DefiBook, me: u32, state: Option<CustodianState>) {
        let Some((_, dk)) = self.kem.clone() else { return };
        let Some(key) = dcu::custody_entropy() else {
            eprintln!("[defi-lane] ⛔ no entropy: this custodian sits batch {} out (it expires and refunds)", book.batch);
            return;
        };
        let n = book.roster.len();
        // ⭐ Earn step 3 — an EarnEpoch run: the rate engine over every pair's book and this custodian's closed lines
        if let Some(raise) = self.run.as_ref().and_then(|r| r.epoch) {
            let books = host.books();
            let Some(lines) = self.epoch_lines.iter().cloned().collect::<Option<Vec<_>>>() else {
                eprintln!("[defi-lane] ⛔ the EarnEpoch of raise {raise}: this custodian does not hold every pair's closed window (it sits out)");
                return;
            };
            let Some(run) = self.run.as_mut() else { return };
            let comm = Self::link(run, me, n);
            run.started = true;
            run.started_ms = unix_ms();
            run.result = Some(spawn_worker(move || {
                let mut p = Party::new(comm, &key);
                dcu::run_epoch_party(&mut p, &books, &lines, raise, &dcu::AUDIT_GATE).map(RunOut::Epoch)
            }));
            return;
        }
        // this custodian's share of each order, opened with its key and the order's epoch key (`None`: a complaint)
        let mut mine: Vec<Option<OrderShare>> = vec![None; book.orders.len()];
        // ⭐ A SHARE IS TIED TO ITS ORDER BY THE ORDER'S OWN COMMITMENT, never by the index it was filed at: the order whose
        // `share_commits[me]` the opened share commits to is its order (the index the file names first, then any other the book
        // holds — a re-fold may renumber a batch's slots). What could not be opened is said with its reason, so a complaint names
        // its cause on the custodian that made it.
        let (mut no_key, mut unopened, mut unmatched) = (0usize, 0usize, 0usize);
        if self.file.batch == book.batch {
            for (index, epoch, epoch_ct, sealed) in &self.file.orders {
                let Some(k) = host.epoch_keys(*epoch).and_then(|(pk, sk)| crate::epoch_key::decapsulate(&pk, &sk, epoch_ct)) else {
                    no_key += 1;
                    continue;
                };
                let Some(s) = dcu::open_epoch_order_share(&dk, &k, me as usize, sealed) else {
                    unopened += 1;
                    continue;
                };
                let names = |k: usize| book.orders.get(k).and_then(|bo| bo.share_commits.get(me as usize)) == Some(&db::order_commit(&s.0, &s.1));
                let at = std::iter::once(*index as usize).chain(0..book.orders.len()).find(|&k| mine.get(k).is_some_and(Option::is_none) && names(k));
                match at {
                    Some(k) => mine[k] = Some(s),
                    None => unmatched += 1,
                }
            }
        }
        let missing = mine.iter().filter(|s| s.is_none()).count();
        if missing > 0 {
            // DIGITAL-CASH-PRIVACY-REVIEWED: failure counts only, on the custodian that complains — the complaint set itself is public in
            // the batch's settlement (`DefiSettleTx::excluded`); no order, share, amount or owner is named.
            eprintln!(
                "[defi-lane] ⛔ batch {}: this custodian holds no share of {missing} of the book's orders — its file names batch {} \
                 ({} filed); {no_key} under an epoch key it does not hold, {unopened} that do not open with its key, {unmatched} that \
                 commit to no order of the book; they refund as the complaint set",
                book.batch,
                self.file.batch,
                self.file.orders.len()
            );
        }
        // a batch run is this custodian's own state's (an EarnEpoch run took the branch above)
        let Some(state) = state else { return };
        let Some(run) = self.run.as_mut() else { return };
        let comm = Self::link(run, me, n);
        let book = book.clone();
        run.started = true;
        run.started_ms = unix_ms();
        run.result = Some(spawn_worker(move || {
            let mut p = Party::new(comm, &key);
            dcu::run_party(&mut p, &book, &state, &mine, &dcu::AUDIT_GATE).map(RunOut::Batch)
        }));
    }

    /// A run's links to the engine: its outbox, each peer's inbox, its own loopback.
    fn link(run: &mut Run, me: u32, n: usize) -> LaneComm {
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        let (self_tx, self_rx) = std::sync::mpsc::channel();
        let mut self_rx = Some(self_rx);
        let mut inbox = Vec::with_capacity(n);
        for j in 0..n as u32 {
            if j == me {
                inbox.push(self_rx.take().unwrap_or_else(|| std::sync::mpsc::channel().1));
            } else {
                let (tx, rx) = std::sync::mpsc::channel();
                run.in_tx.insert(j, tx);
                inbox.push(rx);
            }
        }
        run.out_rx = Some(out_rx);
        LaneComm { me: me as usize, n, out: out_tx, inbox, self_tx, stop: run.stop.clone() }
    }

    /// The engine's outgoing messages as gossip; its finished result as this custodian's part; what a peer has not
    /// acknowledged, again; and this custodian's acknowledgements.
    fn pump(&mut self, me: u32, now_ms: u64) -> Vec<DefiMpcMsg> {
        let mut out = Vec::new();
        let departed = self.departed;
        let Some(run) = self.run.as_mut() else { return out };
        // ⭐ §5.1 — A COPY IS TIMED FROM WHEN IT LEFT THIS NODE, never from when it was queued. MEASURED 2026-11-10 on real
        // nodes (round 20, the DeFi rig): this lane's class carried 151 MB through one node's link for four custody runs whose
        // engine payload is 22-45 MB, the queue held 300-600 cells for the whole run, and the BTC pool's batch 1 expired with
        // its custodians' runs at 1,370 s and 2,476 s of 2,700 s. The timer started at queueing, so a ~270-cell message that
        // waited 20-40 s behind this node's own backlog was sent again before its first copy left, and every copy (new bytes:
        // its `copy` number) was relayed again by every node. The timer starts when a copy leaves, if it is not running.
        // (Resolved BEFORE this pump sends anything: a copy it hands over gets its mark from the runtime after this tick.)
        let mut stopped_epoch = false;
        let mut left_now: Option<u64> = None;
        for s in run.unacked.values_mut().chain(run.my_part.as_mut()) {
            if let Some(t) = s.resolve(departed, now_ms) {
                if !s.resent && matches!(s.msg, DefiMpcMsg::Data { .. }) {
                    run.queue_wait.0 += t.saturating_sub(s.copy_ms);
                    run.queue_wait.1 += 1;
                }
                left_now = Some(left_now.map_or(t, |l| l.max(t)));
            }
        }
        if run.timer_ms.is_none() {
            run.timer_ms = left_now;
        }
        if let Some(rx) = run.out_rx.as_ref() {
            while let Ok((to, msg)) = rx.try_recv() {
                let to = to as u32;
                let Some(k) = run.keys.get(&to) else { continue };
                let seq = run.seq_out.entry(to).or_insert(0);
                let body = seal_body(k, &nonce(run.batch, me, to, *seq), &words(&msg));
                let m = DefiMpcMsg::Data { batch: run.batch, from: me, to, seq: *seq, body, copy: 0 };
                run.unacked.insert((to, *seq), Sent::new(m.clone(), now_ms));
                out.push(m);
                *seq += 1;
            }
        }
        // a lost copy is sent again; the receiver places a repeat exactly once (`next_in`), so a re-send never doubles a step.
        // TCP's shape: only the EARLIEST unacknowledged message to each peer is re-sent (the receiver places in order, so a
        // later one cannot be placed before it), and the wait doubles while nothing is acknowledged. Re-sending every
        // unacknowledged message every 5 s filled the cell channel these large messages share with payouts and blocks, which
        // delayed the very acknowledgements that would stop them (MEASURED 2026-11-08, real nodes: the outbound queue at
        // 4,078 of 4,096, 32,214 messages of the class refused at the bound, a batch's run 1,261 s for 26 messages).
        // The timer runs while a copy that LEFT is unacknowledged or this custodian's part is out (§5.1–5.6): it fires a
        // re-send when the measured wait has passed since it started, backs off, and starts again when the new copy leaves.
        // A message whose latest copy is still in this node's queue is never sent again (TCP never retransmits a segment it
        // has not yet transmitted).
        let resend = run.timer_ms.is_some_and(|t| now_ms.saturating_sub(t) >= run.rto.rto_ms);
        if resend {
            let c = run.copies;
            let mut sent_any = false;
            let mut first_to: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
            for ((to, _), s) in run.unacked.iter_mut() {
                if !first_to.insert(*to) {
                    continue; // only the earliest unacknowledged message per peer (the map is ordered by (to, seq))
                }
                if !matches!(s.leave, Leave::Left(_)) {
                    continue; // its latest copy has not left this node yet
                }
                if let DefiMpcMsg::Data { copy, .. } = &mut s.msg {
                    *copy = c;
                }
                s.resent = true;
                s.copy_ms = now_ms;
                s.leave = Leave::Handed;
                out.push(s.msg.clone());
                sent_any = true;
            }
            if let Some(s) = run.my_part.as_mut().filter(|s| matches!(s.leave, Leave::Left(_))) {
                if let DefiMpcMsg::Part { copy, .. } = &mut s.msg {
                    *copy = c;
                }
                s.copy_ms = now_ms;
                s.leave = Leave::Handed;
                out.push(s.msg.clone());
                sent_any = true;
            }
            if sent_any {
                run.copies = run.copies.wrapping_add(1);
                run.rto.backoff(); // §5.5
            }
            run.timer_ms = None; // §5.6: started again when the copy leaves
        }
        if resend || run.ack_due {
            run.ack_due = false;
            let acks: Vec<DefiMpcMsg> = run
                .next_in
                .iter()
                .filter_map(|(j, next)| {
                    let k = run.keys.get(j)?;
                    Some(DefiMpcMsg::Ack { batch: run.batch, from: me, to: *j, next: *next, tag: ack_tag(k, run.batch, me, *j, *next), copy: run.copies })
                })
                .collect();
            out.extend(acks);
        }
        if run.result.as_ref().is_some_and(std::thread::JoinHandle::is_finished) {
            match run.result.take().map(|h| h.join().unwrap_or(Err("the engine panicked"))) {
                Some(Ok(RunOut::Batch(po))) => {
                    // DIGITAL-CASH-PRIVACY-REVIEWED: the public batch number and a duration, to this node's own log.
                    eprintln!("[defi-lane] batch {}: this custodian's run finished in {} s — {}", run.batch, unix_ms().saturating_sub(run.started_ms) / 1000, run.traffic());
                    run.agreed = Some((po.tick, po.sells, po.j_min, po.excluded.clone(), po.phase1.clone()));
                    if let Ok(bytes) = postcard::to_allocvec(&po.part) {
                        let tags = run.keys.iter().map(|(j, k)| (*j, part_tag(k, run.batch, me, &bytes))).collect();
                        let part = DefiMpcMsg::Part { batch: run.batch, from: me, part: bytes, tags, copy: 0 };
                        run.my_part = Some(Sent::new(part.clone(), now_ms));
                        out.push(part);
                    }
                    run.parts.insert(me, po.part);
                    self.file.next = Some((run.batch, po.next));
                    self.save();
                }
                Some(Ok(RunOut::Epoch(eo))) => {
                    // DIGITAL-CASH-PRIVACY-REVIEWED: the public raise number, the public rate it opens and a duration, to
                    // this node's own log. The EarnEpoch moves no custodian state: nothing is saved.
                    eprintln!("[defi-lane] EarnEpoch {}: this custodian's run finished in {} s at rate {} — {}", run.epoch.unwrap_or(0), unix_ms().saturating_sub(run.started_ms) / 1000, eo.dg, run.traffic());
                    run.eagreed = Some((eo.dg, eo.phase1.clone()));
                    if let Ok(bytes) = postcard::to_allocvec(&eo.part) {
                        let tags = run.keys.iter().map(|(j, k)| (*j, part_tag(k, run.batch, me, &bytes))).collect();
                        let part = DefiMpcMsg::Part { batch: run.batch, from: me, part: bytes, tags, copy: 0 };
                        run.my_part = Some(Sent::new(part.clone(), now_ms));
                        out.push(part);
                    }
                    run.eparts.insert(me, eo.part);
                }
                Some(Err(why)) => {
                    eprintln!("[defi-lane] this custodian's run of batch {} stopped: {why} (the batch expires and refunds)", run.batch);
                    stopped_epoch = run.epoch.is_some();
                }
                None => {}
            }
        }
        // ⛔ A-F316: a stopped EarnEpoch run is dropped by `epoch_tick` and begun again (a pair batch's run ends with its batch)
        self.epoch_run_stopped |= stopped_epoch;
        out
    }

    /// ⭐ Earn step 3 — the EarnEpoch, once every custodian's part is here (every custodian builds the same bytes). It is the
    /// chain object this run PUBLISHES — CHAIN-OBJECT: `DefiEarnEpochTx`, which every node's fold verifies against its own
    /// books before anything moves; nothing here changes state.
    fn earn_epoch(&self, n: usize) -> Option<db::DefiEarnEpochTx> {
        let run = self.run.as_ref()?;
        let raise = run.epoch?;
        let (dg, phase1) = run.eagreed.clone()?;
        if run.published || run.eparts.len() != n {
            return None;
        }
        Some(db::DefiEarnEpochTx { raise, dg, phase1, first: 0, parts: run.eparts.values().cloned().collect() })
    }

    /// The settlement, once every custodian's part is here (every custodian builds the same bytes).
    /// CHAIN-OBJECT: the `DefiSettleTx` this run publishes; an EarnEpoch run publishes none.
    /// ⭐ A-F300 (lane speed5-tests, 2026-12-10): judged ONCE by the door every node runs before it is first published, as
    /// `defi_custody::run_batch` judges its own (BORROWED: a miner tests its block's validity before it submits it, Bitcoin Core
    /// `TestBlockValidity`); one the door refuses is never published — the batch expires and refunds. MEASURED netsim
    /// `ui-live-coin-swaps` 9320199cc: the empty pools 2–4 (no clearing tick) published batch-0 settlements every node refused
    /// ("a statement's weighted sum does not open to zero"), and A-F299's resend sent them again every interval, each one a full
    /// audit verify on every node. The judgment is made while the book holds no part of this settlement (a held chunk would make
    /// the whole object's verdict refuse it for that alone), costs one audit verify a run, and is kept on the run.
    fn settlement(&mut self, book: &DefiBook) -> Option<DefiSettleTx> {
        let run = self.run.as_mut()?;
        if run.epoch.is_some() || run.door == Some(false) {
            return None;
        }
        let (tick, sells, j_min, excluded, phase1) = run.agreed.clone()?;
        if run.published || run.parts.len() != book.roster.len() {
            return None;
        }
        // CHAIN-OBJECT: the leaves of the DefiSettleTx built here, which every node re-derives at its fold
        let leaves = db::settle_leaves(book, tick, j_min, sells, &excluded);
        let t = DefiSettleTx { pair: book.pair, batch: run.batch, tick, sells, j_min, excluded, phase1, first: 0, parts: run.parts.values().cloned().collect(), leaves };
        if run.door.is_none() && book.pending.iter().all(Option::is_none) {
            let verdict = t.verdict(book);
            run.door = Some(verdict.is_ok());
            if let Err(why) = verdict {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a public batch number and the door's fixed sentence; no order, amount or share
                eprintln!("[defi-lane] ⛔ batch {}: this run's settlement is refused by the door every node runs ({why}): it is not published, and the batch expires and refunds", t.batch);
                return None;
            }
        }
        Some(t)
    }

    /// ⭐ A LANE MESSAGE FROM THE WIRE: placed if it is for this custodian; `true` when it is new here (relay it once).
    pub fn on_wire(&mut self, bytes: &[u8]) -> bool {
        let Some(m) = DefiMpcMsg::decode(bytes) else { return false };
        if self.seen.len() >= SEEN_MAX {
            self.seen.clear();
        }
        if !self.seen.insert(*blake3::hash(bytes).as_bytes()) {
            if let Some(r) = self.run.as_mut() {
                r.heard.2 += 1;
            }
            return false;
        }
        if let Some(r) = self.run.as_mut() {
            r.heard.0 += 1;
            r.heard.1 += bytes.len() as u64;
        }
        self.on_msg(&m);
        true
    }

    /// The cell channel's departure count, set by the runtime before each [`Self::tick`] (`CellChannel::departed_net`).
    pub fn set_departed(&mut self, departed: i64) {
        self.departed = departed;
    }

    /// ⭐ WHAT THE CELL CHANNEL DID WITH A MESSAGE THIS LANE HANDED IT (the runtime calls this for every message [`Self::tick`]
    /// returned, with its encoding): queued at departure mark `mark`, or refused at the channel's bound (`None` — it counts
    /// as gone at once, so the re-send timer covers it exactly as it covers a lost copy).
    ///
    /// Its bytes are THIS node's own, so a copy heard back from a peer is never relayed again (Bitcoin's shape: a node never
    /// relays its own inventory back to the network). MEASURED 2026-11-10 by code and run 20: a node never recorded its own
    /// lane messages as seen, so on two nodes every message crossed the link three times — sent, relayed back by its
    /// addressee, relayed again by its sender as new.
    pub fn queued(&mut self, m: &DefiMpcMsg, bytes: &[u8], mark: Option<i64>) {
        if self.seen.len() >= SEEN_MAX {
            self.seen.clear();
        }
        self.seen.insert(*blake3::hash(bytes).as_bytes());
        let Some(run) = self.run.as_mut() else { return };
        let len = bytes.len() as u64;
        // a refused copy never entered the queue: the lowest mark, gone at the next look
        let leave = Leave::At(mark.unwrap_or(i64::MIN));
        let count = |c: &mut (u64, u64)| {
            c.0 += 1;
            c.1 += len;
        };
        match m {
            DefiMpcMsg::Data { batch, to, seq, copy, .. } if *batch == run.batch => {
                let Some(s) = run.unacked.get_mut(&(*to, *seq)).filter(|s| matches!(s.msg, DefiMpcMsg::Data { copy: c, .. } if c == *copy)) else {
                    return;
                };
                if s.leave == Leave::Handed {
                    s.leave = leave;
                }
                if s.resent {
                    count(&mut run.sent_again);
                } else {
                    count(&mut run.sent_first);
                }
            }
            DefiMpcMsg::Part { batch, copy, .. } if *batch == run.batch => {
                let Some(s) = run.my_part.as_mut().filter(|s| matches!(s.msg, DefiMpcMsg::Part { copy: c, .. } if c == *copy)) else {
                    return;
                };
                if s.leave == Leave::Handed {
                    s.leave = leave;
                }
                count(&mut run.part_sent);
            }
            _ => count(&mut run.sent_other),
        }
    }

    /// Keep a message that cannot be placed yet (bounded; a repeated copy is kept once).
    fn keep(&mut self, m: &DefiMpcMsg) {
        if self.early.len() < 64 * db::MAX_ROSTER && !self.early.contains(m) {
            self.early.push(m.clone());
        }
    }

    /// ⭐ A GOSSIPED LANE MESSAGE: a handshake to this custodian, an engine message to it, a peer's part. Nothing it says is
    /// believed without its tag under the pair key (a handshake is an encapsulation only this custodian can open).
    /// ⭐ spec §18.12 — keep a buyer's slot for the next batch's slots (once per nullifier; the oldest dropped past the bound).
    /// ⭐ A-F114 — A COMMITTEE MEMBER'S COVER SHARE (audit 23:30): while a batch takes its slots, a member that is NOT the
    /// batch's builder (`batch mod n`) proves `⌈2·SLOTS / n⌉` covers off the tick thread, then submits them as ordinary slots
    /// to every custodian (`DefiMpcMsg::Submit`) and relays their wrappers (`wrapper_relay` → `WireMsg::CanonWrappers`),
    /// holding them itself too. One share a batch. SAFE AT SCALE: a member's work is a constant share of a fixed-size batch.
    /// A share that never arrives costs nothing but time: the builder proves the covers it lacks (`build_slots`).
    fn cover_share_tick<H: DefiHost>(&mut self, host: &mut H, book: &DefiBook, me: u32, out: &mut Vec<DefiMpcMsg>) {
        let n = book.roster.len() as u64;
        if n < 2 || book.batch % n == u64::from(me) || !book.is_open() || book.slotted || book.batch_closed(host.score()) {
            return;
        }
        if let Some((b, rx)) = self.share_job.as_ref() {
            if *b != book.batch {
                self.share_job = None;
            } else {
                match rx.try_recv() {
                    Ok(r) => {
                        self.share_job = None;
                        let Some((claims, orders, ws)) = r else { return };
                        for (claim, body) in claims.iter().map(|c| (true, c.encode())).chain(orders.iter().map(|o| (false, o.encode()))) {
                            if let Some(body) = body {
                                out.push(DefiMpcMsg::Submit { claim, body });
                            }
                        }
                        host.hold_wrappers(ws.iter().map(|(nf, _, w)| (*nf, w.clone())).collect());
                        for (nf, lc, w) in ws {
                            if let Ok(bytes) = postcard::to_allocvec(&(vec![(nf, lc)], w)) {
                                self.wrapper_relay.push(bytes);
                            }
                        }
                        self.share_sent = Some(book.batch);
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => self.share_job = None,
                }
                return;
            }
        }
        if self.share_sent == Some(book.batch) {
            return;
        }
        let (Some(w), Some((epoch, pk)), Some(key)) = (host.canon_cover_window(), host.seal_epoch(), dcu::custody_entropy()) else { return };
        let k = (2 * db::SLOTS).div_ceil(n as usize);
        let (tx, rx) = std::sync::mpsc::channel();
        let book2 = book.clone();
        spawn_worker(move || {
            let _ = tx.send(build_cover_share(&book2, epoch, &pk, k, &key, &w));
        });
        self.share_job = Some((book.batch, rx));
    }

    fn take_submission(&mut self, m: &DefiMpcMsg) {
        let DefiMpcMsg::Submit { claim, body } = m else { return };
        if *claim {
            if let Some(c) = db::DefiClaimTx::decode(body) {
                // a slot sent again carries a fresher member leg: it takes the older one's place
                if let Some(p) = self.pending_claims.iter_mut().find(|p| p.nullifier == c.nullifier) {
                    *p = c;
                } else {
                    if self.pending_claims.len() >= DEFI_INTAKE_MAX {
                        self.pending_claims.remove(0);
                    }
                    self.pending_claims.push(c);
                }
            }
        } else if let Some(o) = db::DefiOrderTx::decode(body) {
            if let Some(p) = self.pending_orders.iter_mut().find(|p| p.nullifier == o.nullifier) {
                *p = o;
            } else {
                if self.pending_orders.len() >= DEFI_INTAKE_MAX {
                    self.pending_orders.remove(0);
                }
                self.pending_orders.push(o);
            }
        }
    }

    /// ⭐ THE BATCH'S SLOTS, when this custodian publishes them (spec §18.12): the batch closed for intake, its slots not yet
    /// applied, and this custodian the batch's publisher (`batch mod n`); then every other custodian too, a few fold steps on
    /// (a publisher offline never stalls the batch — the first slots to apply win). The oldest live real slots (their legs
    /// hold here, their nullifiers unspent), then covers to exactly `SLOTS` each.
    fn slots_due<H: DefiHost>(&mut self, host: &H, book: &DefiBook) -> Option<(Vec<db::DefiSlotsTx>, Vec<([u8; 32], Vec<u8>)>)> {
        let me = self.me_index? as u64;
        let n = book.roster.len() as u64;
        let score = host.score();
        if !book.is_open() || book.slotted || !book.batch_closed(score) || self.slots_sent == Some(book.batch) || n == 0 {
            return None;
        }
        // the fallback publishes only into a batch none of whose parts applied: two publishers' parts never mix in one batch
        let late = score >= book.opened_at.saturating_add(db::BATCH_STEPS).saturating_add(SLOTS_FALLBACK_STEPS) && book.slot_parts == 0;
        if book.batch % n != me && !late {
            return None;
        }
        // a build in flight for this batch: its result, when it is ready
        if let Some((b, rx)) = self.slot_job.as_ref() {
            if *b == book.batch {
                return match rx.try_recv() {
                    Ok(t) => {
                        self.slot_job = None;
                        if t.is_none() {
                            crate::refusal_said::once(SITS_OUT, "the batch's slot build produced no slots (built again next tick)");
                        }
                        t
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => None,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        self.slot_job = None;
                        crate::refusal_said::once(SITS_OUT, "the batch's slot build ended without an answer (built again next tick)");
                        None
                    }
                };
            }
        }
        let held = self.pending_orders.len() + self.pending_claims.len();
        // each drop is counted under its kind and its fate, so a slot that leaves the intake says why (MEASURED 2026-11-10,
        // launch_trade.py scoped: a filled BTC buy's claim never landed and both custodians logged only "1 slot(s) can never
        // be carried", which named neither the slot's kind nor which dead branch it took)
        let mut dropped: std::collections::BTreeMap<(&'static str, SlotFate), usize> = std::collections::BTreeMap::new();
        self.pending_orders.retain(|o| {
            let fate = host.slot_fate(&o.member_carrier, &o.member_tuple, o.leaf_commit, o.nullifier, o.tag_epoch);
            // ⭐ EARN STEP 3 — an order made for a batch that opened at another income index is never carried (the slots door
            // refuses it, and the index only rises): it leaves the intake here, so it can never hold a batch's slots back (its
            // note was never spent; its wallet places it again at the open batch's index)
            let stale = o.self_valid(book.t).is_some() || o.index != book.batch_index;
            if fate != SlotFate::Carried || stale {
                *dropped.entry(("order", if stale && fate == SlotFate::Carried { SlotFate::Dead } else { fate })).or_default() += 1;
                return false;
            }
            true
        });
        self.pending_claims.retain(|c| {
            let fate = host.slot_fate(&c.member_carrier, &c.member_tuple, c.leaf_commit, c.nullifier, c.tag_epoch);
            if fate != SlotFate::Carried {
                *dropped.entry(("claim", fate)).or_default() += 1;
                return false;
            }
            true
        });
        let left = self.pending_orders.len() + self.pending_claims.len();
        if left < held {
            // DIGITAL-CASH-PRIVACY-REVIEWED: COUNTS by kind and fixed fate only; no order, amount, nullifier or owner.
            eprintln!("[defi-lane] {} slot(s) can never be carried and left this custodian's intake: {dropped:?}", held - left);
        }
        let Some((epoch, pk)) = host.seal_epoch() else {
            crate::refusal_said::once(SITS_OUT, "no released epoch key to seal the batch's slots to");
            return None;
        };
        let Some(key) = dcu::custody_entropy() else {
            crate::refusal_said::once(SITS_OUT, "this custodian has no custody entropy");
            return None;
        };
        // a slot whose leg is still pending here waits for a later batch: the chain would refuse it now
        let orders: Vec<db::DefiOrderTx> = self
            .pending_orders
            .iter()
            .filter(|o| o.share_commits.len() == book.roster.len() && host.slot_live(&o.member_carrier, &o.member_tuple, o.leaf_commit, o.nullifier, o.tag_epoch))
            .take(db::SLOTS)
            .cloned()
            .collect();
        let claims: Vec<db::DefiClaimTx> =
            self.pending_claims.iter().filter(|c| host.slot_live(&c.member_carrier, &c.member_tuple, c.leaf_commit, c.nullifier, c.tag_epoch)).take(db::SLOTS).cloned().collect();
        if orders.len() < self.pending_orders.len().min(db::SLOTS) || claims.len() < self.pending_claims.len().min(db::SLOTS) {
            crate::refusal_said::once(SITS_OUT, "a slot in the intake is not live here yet (its leg wrapper not held, or its shares made for another roster): it waits for a later batch");
        }
        // ⭐ A-F114: under the constant chain a cover's leg is its wrapper over a window span (no member book, no anchor); a
        // window too short to hold a span gives no batch yet (it waits). ONE END A BATCH (A-F26's class): the batch carries
        // only the real slots whose wrappers name the end most of them name, and its covers are proven to that end; a slot
        // at another end waits for a later batch (its wallet's newest aligned end becomes the common one).
        let (orders, claims, canon) = if crate::canon_chain::canon_live() {
            let mut count: Vec<(crate::spend_frontier::Digest4, usize)> = Vec::new();
            for nf in orders.iter().map(|o| o.nullifier).chain(claims.iter().map(|c| c.nullifier)) {
                if let Some(e) = host.slot_wrapper_end(nf) {
                    match count.iter_mut().find(|(x, _)| *x == e) {
                        Some((_, n)) => *n += 1,
                        None => count.push((e, 1)),
                    }
                }
            }
            let common = count.iter().max_by_key(|(_, n)| *n).map(|(e, _)| *e);
            let at = |nf: [u64; 8]| common.is_some_and(|e| host.slot_wrapper_end(nf) == Some(e));
            let orders: Vec<db::DefiOrderTx> = orders.into_iter().filter(|o| at(o.nullifier)).collect();
            let claims: Vec<db::DefiClaimTx> = claims.into_iter().filter(|c| at(c.nullifier)).collect();
            let Some(window) = host.canon_cover_window_at(common) else {
                crate::refusal_said::once(SITS_OUT, "no canon record closes a whole epoch at the batch's end, so no cover can be proven yet");
                return None;
            };
            (orders, claims, Some(window))
        } else {
            (orders, claims, None)
        };
        let books = if canon.is_some() {
            Vec::new()
        } else {
            // A-F26: every cover is proven at the batch's epoch anchor so no partition by anchor tells real from cover
            let Some((anchor_ordinal, anchor_root, anchor_frontier)) = host.epoch_anchor_info() else {
                crate::refusal_said::once(SITS_OUT, "no epoch anchor to prove the batch's covers at");
                return None;
            };
            let b = host.cover_books(2 * db::SLOTS - orders.len() - claims.len(), anchor_ordinal, anchor_root, &anchor_frontier);
            if b.is_empty() {
                crate::refusal_said::once(SITS_OUT, "no member book to draw the batch's covers from");
                return None;
            }
            b
        };
        self.slot_job = Some((book.batch, start_slot_build(host, &book, epoch, pk, orders, claims, books, key, canon)));
        None
    }

    pub fn on_msg(&mut self, m: &DefiMpcMsg) {
        if matches!(m, DefiMpcMsg::Submit { .. }) {
            self.take_submission(m);
            return;
        }
        let Some(me) = self.me_index else { return };
        let started = self.run.as_ref().is_some_and(|r| r.started);
        match m {
            DefiMpcMsg::Submit { .. } => {}
            DefiMpcMsg::Hello { batch, from, cts, .. } => {
                let Some((_, ct)) = cts.iter().find(|(to, _)| *to == me) else { return };
                if self.run.as_ref().is_some_and(|r| r.batch == *batch) {
                    if let Some(run) = self.run.as_mut() {
                        if run.keys.contains_key(from) {
                            // the peer is still handshaking, so it never received this custodian's confirmation: answer again
                            run.reconfirm.entry(*from).or_insert((false, 0)).0 = true;
                        }
                    }
                    self.accept_hello(me, *from, ct);
                } else if self.early_hello.len() < db::MAX_ROSTER {
                    self.early_hello.entry((*batch, *from)).or_insert_with(|| ct.clone());
                }
            }
            DefiMpcMsg::Confirm { batch, from, to, tag } => {
                if *to != me {
                    return;
                }
                if !self.run.as_ref().is_some_and(|r| r.batch == *batch) {
                    self.keep(m);
                    return;
                }
                let hit = self.run.as_ref().and_then(|run| {
                    if run.keys.contains_key(from) {
                        return None;
                    }
                    run.cand.get(from).and_then(|cs| cs.iter().find(|(k, _)| confirm_tag(k, *batch, *from, me) == *tag).map(|(k, _)| *k))
                });
                if let Some(k) = hit {
                    if let Some(run) = self.run.as_mut() {
                        run.keys.insert(*from, k);
                    }
                } else if !self.run.as_ref().is_some_and(|r| r.keys.contains_key(from)) {
                    // a confirmation that arrived before the handshake it answers (or a forger's): kept for the next pass
                    self.keep(m);
                }
            }
            DefiMpcMsg::Data { batch, from, to, seq, body, .. } => {
                if *to != me {
                    return;
                }
                if !started {
                    self.keep(m);
                    return;
                }
                let Some(run) = self.run.as_mut().filter(|r| r.batch == *batch) else { return };
                let Some(k) = run.keys.get(from) else { return };
                let Some(msg) = open_body(k, &nonce(*batch, *from, *to, *seq), body).and_then(|b| unwords(&b)) else { return };
                let next = *run.next_in.get(from).unwrap_or(&0);
                if *seq < next {
                    run.ack_due = true; // a repeat: the sender missed the acknowledgement
                    return;
                }
                run.held_in.insert((*from, *seq), msg);
                loop {
                    let want = *run.next_in.get(from).unwrap_or(&0);
                    let Some(msg) = run.held_in.remove(&(*from, want)) else { break };
                    if let Some(tx) = run.in_tx.get(from) {
                        let _ = tx.send(msg);
                    }
                    run.next_in.insert(*from, want + 1);
                    run.ack_due = true;
                    run.placed += 1;
                }
            }
            DefiMpcMsg::Ack { batch, from, to, next, tag, .. } => {
                if *to != me {
                    return;
                }
                if let Some(run) = self.run.as_mut().filter(|r| r.batch == *batch) {
                    if run.keys.get(from).is_some_and(|k| ack_tag(k, *batch, *from, *to, *next) == *tag) {
                        let now = unix_ms();
                        // the latest-departed acknowledged message never re-sent: its round trip runs from when it LEFT this
                        // node (§5.1), never from its wait in this node's own queue
                        let mut newest_clean: Option<u64> = None;
                        let before = run.unacked.len();
                        run.unacked.retain(|(j, s), sent| {
                            let acked = *j == *from && *s < *next;
                            if acked && !sent.resent {
                                if let Some(t) = sent.left_at() {
                                    newest_clean = Some(newest_clean.map_or(t, |n| n.max(t)));
                                }
                            }
                            !acked
                        });
                        if run.unacked.len() < before {
                            // new data acknowledged (§5.3): a clean sample updates the estimate, the timer collapses to it
                            // and starts again for what is still out and has left this node (or stops, and starts when it
                            // leaves)
                            match newest_clean {
                                Some(t) => {
                                    let r = now.saturating_sub(t);
                                    run.rto.sample(r);
                                    run.rtt.0 += r;
                                    run.rtt.1 += 1;
                                }
                                None => run.rto.collapse(),
                            }
                            let out_left = run.unacked.values().chain(run.my_part.as_ref()).any(|s| s.left_at().is_some());
                            run.timer_ms = out_left.then_some(now);
                        }
                    }
                }
            }
            DefiMpcMsg::Part { batch, from, part, tags, .. } => {
                if !started {
                    self.keep(m);
                    return;
                }
                let Some(run) = self.run.as_mut().filter(|r| r.batch == *batch) else { return };
                let (Some(k), Some((_, tag))) = (run.keys.get(from), tags.iter().find(|(to, _)| *to == me)) else { return };
                if part_tag(k, *batch, *from, part) != *tag {
                    return;
                }
                // a gossiped part is a wire object: ONE encoding — a tolerated tail would be a second (decode_exact)
                if run.epoch.is_some() {
                    if let Some(p) = crate::chain_object::decode_exact::<db::EpochPart>(part) {
                        run.eparts.entry(*from).or_insert(p);
                    }
                } else if let Some(p) = crate::chain_object::decode_exact::<CustodianPart>(part) {
                    run.parts.entry(*from).or_insert(p);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defi_batch::BookOrder;

    struct TestHost {
        book: DefiBook,
        events: Vec<DefiEvent>,
        epoch: (crate::epoch_key::EpochPublicKey, crate::epoch_key::EpochSecretKey),
        published: Vec<DefiSettleTx>,
        expires: Vec<db::DefiExpireTx>,
        slots: Vec<db::DefiSlotsTx>,
        /// A-F308 pins: the pool refuses every slots part for a stale wrapper
        stale_slots: bool,
        at: u64,
        at_ms: u64,
    }
    impl DefiHost for TestHost {
        fn book(&self) -> DefiBook {
            self.book.clone()
        }
        fn score(&self) -> u64 {
            self.at
        }
        fn chain_ms(&self) -> u64 {
            self.at_ms
        }
        fn drain_defi_events(&mut self) -> Vec<DefiEvent> {
            std::mem::take(&mut self.events)
        }
        fn epoch_keys(&self, epoch: u64) -> Option<(crate::epoch_key::EpochPublicKey, crate::epoch_key::EpochSecretKey)> {
            (epoch == 0).then(|| crate::epoch_release::test_epoch_keypair())
        }
        fn publish_settle(&mut self, t: &DefiSettleTx) -> bool {
            self.published.push(t.clone());
            true
        }
        fn bonded_custody(&self) -> Vec<Vec<u8>> {
            self.book.eks.clone()
        }
        fn publish_handover(&mut self, _t: &crate::defi_handover::DefiHandoverTx) -> bool {
            false
        }
        fn drain_intake(&mut self) -> Vec<(bool, Vec<u8>)> {
            Vec::new()
        }
        fn seal_epoch(&self) -> Option<(u64, crate::epoch_key::EpochPublicKey)> {
            None
        }
        fn epoch_anchor_info(&self) -> Option<(u64, crate::spend_frontier::Digest4, crate::spend_frontier::PoseidonSpendFrontier)> {
            None
        }
        fn cover_books(&self, _k: usize, _ao: u64, _ar: crate::spend_frontier::Digest4, _af: &crate::spend_frontier::PoseidonSpendFrontier) -> Vec<([u8; 32], crate::member_witness::MemberWitnessBook)> {
            Vec::new()
        }
        fn slot_live(&self, _carrier: &[u8], _tuple: &[u8], _leaf_commit: [u64; 8], _nf: [u64; 8], _tag_epoch: u64) -> bool {
            true
        }
        fn publish_slots(&mut self, t: &db::DefiSlotsTx) -> SlotsPooled {
            if self.stale_slots {
                return SlotsPooled::StaleWrapper;
            }
            self.slots.push(t.clone());
            SlotsPooled::Taken
        }
        fn publish_expire(&mut self, t: &db::DefiExpireTx) -> bool {
            self.expires.push(t.clone());
            true
        }
    }

    /// ⛔ A-F303 (MEASURED netsim `ui-live-coin-swaps`, 0ece17170, 2026-12-10, the standing line): batch 9's slots applied on both
    /// pairs, a fold reorg took them back off (slot parts 0b0000), and with `slots_sent` set nothing pooled them again for the rest
    /// of the run. Here, through `keep_slots` as the tick calls it: within the interval nothing goes; past it, exactly the parts
    /// the book has not applied go again, byte for byte, once per interval; a slotted book or another batch sends nothing.
    /// RED on the code before: no part was ever pooled again.
    /// TWO-PARTY-REVIEWED: this custodian's pooled parts (the lane's cache) against the chain's book (the source) on one node, as
    /// A-F299's pin; every node's slots door judges a re-pooled part as the first (`DefiSlotsTx::verdict`), the whole flow is the
    /// netsim coin-swaps proof.
    #[test]
    fn af303_slots_a_re_fold_took_off_the_chain_are_pooled_again_byte_for_byte_and_only_the_missing_parts() {
        let part = |p: u8| db::DefiSlotsTx { pair: 0, batch: 9, part: p, orders: Vec::new(), claims: Vec::new() };
        let parts: Vec<db::DefiSlotsTx> = (0..4u8).map(part).collect();
        let book = DefiBook { batch: 9, slot_parts: 0b0000, slotted: false, ..DefiBook::default() };
        let mut host = TestHost {
            book: book.clone(),
            events: Vec::new(),
            epoch: crate::epoch_release::test_epoch_keypair(),
            published: Vec::new(),
            expires: Vec::new(),
            slots: Vec::new(),
            stale_slots: false,
            at: 100,
            at_ms: 0,
        };
        let (mut lane, _tx) = running_lane([7u8; 32]);
        lane.slots_out = Some(SlotsOut { batch: 9, at: 100, parts: parts.clone(), ws: Vec::new() });
        host.at = 100 + SLOTS_RESEND_STEPS - 1;
        lane.keep_slots(&mut host, &book);
        assert!(host.slots.is_empty(), "within the interval nothing is pooled again");
        host.at = 100 + SLOTS_RESEND_STEPS;
        lane.keep_slots(&mut host, &book);
        assert_eq!(host.slots, parts, "⛔ A-F303: slots a re-fold took off the chain were never pooled again");
        // two parts applied since: only the other two go, at the next interval
        host.slots.clear();
        let half = DefiBook { slot_parts: 0b0101, ..book.clone() };
        host.at += 1;
        lane.keep_slots(&mut host, &half);
        assert!(host.slots.is_empty(), "once per interval, not every tick");
        host.at += SLOTS_RESEND_STEPS;
        lane.keep_slots(&mut host, &half);
        assert_eq!(host.slots, vec![part(1), part(3)], "only the parts the book has not applied go again");
        // a slotted book, and then another batch, send nothing; the other batch drops what was held
        host.slots.clear();
        host.at += SLOTS_RESEND_STEPS;
        lane.keep_slots(&mut host, &DefiBook { slot_parts: 0b1111, slotted: true, ..book.clone() });
        assert!(host.slots.is_empty(), "a slotted book needs nothing again");
        // a re-fold that rewinds the book to an earlier batch keeps the parts (MEASURED netsim 0e2679660: batch 8 → 7 → 8), and
        // the batch's return pools them again once due
        lane.keep_slots(&mut host, &DefiBook { batch: 8, slot_parts: 0b1111, slotted: true, ..book.clone() });
        assert!(host.slots.is_empty() && lane.slots_out.is_some(), "⛔ A-F303: a rewind to an earlier batch dropped the kept parts");
        host.at += SLOTS_RESEND_STEPS;
        lane.keep_slots(&mut host, &book);
        assert_eq!(host.slots, parts, "the batch's return pools its parts again");
        host.slots.clear();
        host.at += SLOTS_RESEND_STEPS;
        lane.keep_slots(&mut host, &DefiBook { batch: 10, ..book.clone() });
        assert!(host.slots.is_empty() && lane.slots_out.is_none(), "a later batch drops the held parts");
        assert!(!slots_resend_due(9, 0, &DefiBook { batch: 9, slotted: true, ..DefiBook::default() }, u64::MAX));
    }

    /// ⛔ A-F308 (MEASURED netsim `ui-live-coin-swaps`, 34ffd2171, 2026-12-10): pair 0's Earn batch 7 kept parts whose absence
    /// wrappers went stale (their spend epoch closed while a re-fold held them off the chain); every resend was refused at the
    /// pool and `slots_sent` kept the batch from being built again, so the pool stood on batch 7 to the run's end. Here, through
    /// `keep_slots` as the tick calls it: a batch NO part of which applied drops its stale build and clears `slots_sent` (so
    /// `slots_due` builds it again with fresh wrappers); a part-applied batch keeps its build byte for byte (two builds never
    /// mix); a fresh build is kept. RED on the code before: the stale build was kept for ever.
    /// TWO-PARTY-REVIEWED: this custodian's kept build (the lane's cache) against the pool's answer and the chain's book; the
    /// rebuild and the slots door on every node are the netsim coin-swaps proof.
    #[test]
    fn af308_a_kept_build_whose_wrappers_went_stale_is_built_again_only_when_no_part_applied() {
        let part = |p: u8| db::DefiSlotsTx { pair: 0, batch: 7, part: p, orders: Vec::new(), claims: Vec::new() };
        let parts: Vec<db::DefiSlotsTx> = (0..4u8).map(part).collect();
        let book = DefiBook { batch: 7, slot_parts: 0b0000, slotted: false, ..DefiBook::default() };
        let mut host = TestHost {
            book: book.clone(),
            events: Vec::new(),
            epoch: crate::epoch_release::test_epoch_keypair(),
            published: Vec::new(),
            expires: Vec::new(),
            slots: Vec::new(),
            stale_slots: true,
            at: 100 + SLOTS_RESEND_STEPS,
            at_ms: 0,
        };
        let (mut lane, _tx) = running_lane([7u8; 32]);
        // a part applied: the build stays byte for byte even though the pool calls it stale
        lane.slots_sent = Some(7);
        lane.slots_out = Some(SlotsOut { batch: 7, at: 100, parts: parts.clone(), ws: Vec::new() });
        lane.keep_slots(&mut host, &DefiBook { slot_parts: 0b0001, ..book.clone() });
        assert!(lane.slots_out.is_some() && lane.slots_sent == Some(7), "a part-applied batch keeps its one build");
        // no part applied, the pool refuses the kept parts for stale wrappers: the build is dropped and the batch built again
        host.at += SLOTS_RESEND_STEPS;
        lane.keep_slots(&mut host, &book);
        assert!(lane.slots_out.is_none(), "⛔ A-F308: a stale build no part of which applied was kept for ever");
        assert_eq!(lane.slots_sent, None, "⛔ A-F308: slots_sent still kept slots_due from building the batch again");
        // CALIBRATION: a build the pool still takes is kept and pooled again
        host.stale_slots = false;
        lane.slots_sent = Some(7);
        lane.slots_out = Some(SlotsOut { batch: 7, at: 100, parts: parts.clone(), ws: Vec::new() });
        host.at += SLOTS_RESEND_STEPS;
        lane.keep_slots(&mut host, &book);
        assert!(lane.slots_out.is_some() && lane.slots_sent == Some(7) && host.slots == parts, "a fresh build is pooled again and kept");
    }

    /// ⛔ A-F306 S-REASON-DROPPED (lane speed5-tests, 2026-12-10): the lane's one way to hand its own object to its pool says the
    /// pool's refusal, once per cause, at the publish's own door — the settlement's as the slots' always did. RED before: the
    /// settlement, expiry, handover and EarnEpoch publishes were `.is_ok()` and no line named a refusal (netsim 17b67116c: batch 3
    /// slotted and run from sim 420 s to 2,160 s with "settlement out false" and nothing said why).
    #[test]
    fn af306_a_refused_publish_says_the_pools_cause_at_its_own_door() {
        const DOOR: &str = "af306 pin door: a DeFi batch's settlement is refused by this node's pool";
        assert!(pooled(Ok::<(), crate::mempool::MempoolError>(()), DOOR), "a pooled object is pooled");
        assert!(!pooled(Err::<(), _>(crate::mempool::MempoolError::InvalidProof), DOOR), "a refused object is not pooled");
        // the refusal was said at this door with the pool's own cause: saying it again is no first time
        assert!(!crate::refusal_said::once(DOOR, crate::mempool::MempoolError::InvalidProof.cause()), "⛔ A-F306: the pool's refusal was not said at its door");
        assert!(crate::refusal_said::once(DOOR, "another cause"), "a different cause at the same door is still news");
    }

    /// ⛔ S-REASON-DROPPED (lane speed5-tests, 2026-12-09): a built batch's slot whose wrapper is not in the build's set is counted
    /// (and said once), and a batch whose every slot has one counts none — the publication refuses the first kind, so the build
    /// names it. Keys are the slots' published tags as bytes (`leaf_to_cm_bytes`), the key `publish_defi_slots` looks up.
    #[test]
    fn a_built_slot_with_no_wrapper_in_its_build_set_is_counted_and_a_wrapped_batch_counts_none() {
        let order = |nf: [u64; 8]| db::DefiOrderTx {
            pair: 0,
            amount_commit: [0; 8],
            limit_commit: [0; 8],
            share_commits: Vec::new(),
            epoch: 0,
            epoch_ct: Vec::new(),
            sealed: Vec::new(),
            share_proof: Vec::new(),
            nullifier: nf,
            leaf_commit: [0; 8],
            member_carrier: Vec::new(),
            member_tuple: Vec::new(),
            index: 0,
            tag_epoch: 0,
            change_note: Vec::new(),
            change_clue: Vec::new(),
        };
        let (real, cover) = ([0x11; 8], [0x22; 8]);
        let part = db::DefiSlotsTx { pair: 0, batch: 1, part: 0, orders: vec![order(real), order(cover)], claims: Vec::new() };
        let key = crate::spend_frontier::leaf_to_cm_bytes;
        let only_real = vec![(key(real), vec![1u8])];
        assert_eq!(say_unwrapped_slots(std::slice::from_ref(&part), &only_real, &[real]), 1, "⛔ the cover's missing wrapper was not counted");
        let both = vec![(key(real), vec![1u8]), (key(cover), vec![2u8])];
        assert_eq!(say_unwrapped_slots(std::slice::from_ref(&part), &both, &[real]), 0, "a batch whose every slot is wrapped counts none");
        assert_eq!(say_unwrapped_slots(std::slice::from_ref(&part), &[], &[real]), 2, "an empty set leaves both slots unwrapped");
    }

    /// ⭐ PILLAR 11 (lane eco, 2026-12-07; the landing gate counted `slots_due` untested on fd10/fd11): a closed batch is slotted by
    /// ITS publisher (`batch % roster`); another custodian leaves that batch's intake untouched until the late rule (no part applied
    /// past `BATCH_STEPS + SLOTS_FALLBACK_STEPS`), then judges it itself — and a batch some part of which already applied is never
    /// taken over (two publishers' parts never mix). The intake's judgment is what is observed: an order made at another income
    /// index can never be carried (the slots door refuses it), so it leaves the intake the pass this custodian judges the batch.
    /// SAFE-FALLBACK: the late-publisher rule is a no-halt rule — a stalled batch is slotted by another custodian through the same
    /// slots door and the same verdict, so it checks exactly as much as the batch's own publisher and costs only the wait.
    #[test]
    fn slots_due_waits_for_the_batchs_own_publisher_and_takes_over_only_past_the_late_rule_with_no_part_applied() {
        let book = DefiBook {
            roster: vec![[7u8; 32], [8u8; 32]],
            eks: vec![vec![1u8; 4], vec![2u8; 4]],
            pool_commits: vec![Default::default(); 2],
            fee_commits: db::launch_fee_commits(0, 2),
            close_commits: db::launch_close_commits(0, 2),
            t: 0,
            batch: 1, // 1 % 2 = member 1's batch; this lane is member 0
            opened_at: 0,
            slotted: false,
            slot_parts: 0,
            batch_index: 0,
            ..DefiBook::default()
        };
        assert!(book.is_open(), "the fixture's pool is open");
        let stale_order = db::DefiOrderTx {
            pair: 0,
            amount_commit: [0; 8],
            limit_commit: [0; 8],
            share_commits: vec![[0; 4]; 2],
            epoch: 0,
            epoch_ct: Vec::new(),
            sealed: Vec::new(),
            share_proof: Vec::new(),
            nullifier: [0x5A; 8],
            leaf_commit: [0x5B; 8],
            member_carrier: Vec::new(),
            member_tuple: Vec::new(),
            index: 99, // another income index: never carried
            tag_epoch: 0,
            // TWO-PARTY-REVIEWED: NW1-SPLIT's change fields, well formed (the fuzz fixture's shape), so the order differs from a
            // carried one by its index alone
            change_note: vec![7u8; crate::cover::PQ_NOTE_BYTES],
            change_clue: vec![8u8; crate::peg_in_tx::OWNER_CLUE_MAX],
        };
        let (pk, sk) = crate::epoch_release::test_epoch_keypair();
        let closed = db::BATCH_STEPS;
        let mut host = TestHost { book: book.clone(), events: Vec::new(), epoch: (pk, sk), published: Vec::new(), expires: Vec::new(), slots: Vec::new(), stale_slots: false, at: closed, at_ms: 0 };
        let mut lane = DefiLane::new(None, None);
        lane.me_index = Some(0);
        lane.pending_orders.push(stale_order.clone());

        assert!(lane.slots_due(&host, &book).is_none(), "member 1's batch is not slotted by member 0");
        assert_eq!(lane.pending_orders.len(), 1, "⛔ another custodian's batch was judged by this one before the late rule");

        host.at = closed + SLOTS_FALLBACK_STEPS - 1;
        assert!(lane.slots_due(&host, &book).is_none());
        assert_eq!(lane.pending_orders.len(), 1, "⛔ one step before the late rule this custodian took over the batch");

        let applied = DefiBook { slot_parts: 1, ..book.clone() };
        host.at = closed + SLOTS_FALLBACK_STEPS;
        assert!(lane.slots_due(&host, &applied).is_none());
        assert_eq!(lane.pending_orders.len(), 1, "⛔ a batch some part of which applied was taken over: two publishers' parts would mix");

        // past the late rule, no part applied: this custodian judges the batch's intake itself (no epoch key here, so no slots)
        assert!(lane.slots_due(&host, &book).is_none(), "the test host releases no epoch key: no slots are built");
        assert!(lane.pending_orders.is_empty(), "⛔ past the late rule this custodian never judged the stalled batch's intake");

        // CALIBRATION: on its OWN batch, member 0 judges the intake at once, with no wait
        let own = DefiBook { batch: 2, ..book.clone() };
        lane.pending_orders.push(stale_order);
        host.at = closed;
        assert!(lane.slots_due(&host, &own).is_none());
        assert!(lane.pending_orders.is_empty(), "the batch's own publisher judges its intake the pass the batch closes");
    }

    /// ⭐ A STOPPED BATCH CANNOT HOLD A POOL: past its window any node publishes the expiry, the expiry passes the door's own verdict, and it goes again if it did not land; within the window nothing is published.
    /// ⭐ A-F114 — A COMMITTEE MEMBER'S COVER SHARE, ITS RULES: the batch's own builder (`batch mod n`) proves no share; a member
    /// proves one share a batch, and only while the batch takes slots; a finished share is submitted as ordinary slots and marks
    /// the batch's share sent; a job left from another batch, or one whose worker is gone, is dropped (the builder proves what
    /// it lacks); a member with no cover window starts nothing.
    /// TWO-PARTY-REVIEWED: this member's lane against the chain's book (the host double); the covers' crossing to every custodian
    /// is the netsim coin-swaps proof.
    #[test]
    fn a_members_cover_share_is_one_a_batch_from_a_non_builder_while_the_batch_takes_slots() {
        let book = DefiBook {
            batch: 1,
            roster: vec![[7u8; 32], [8u8; 32]],
            eks: vec![vec![1u8; 4], vec![2u8; 4]],
            pool_commits: vec![Default::default(); 2],
            fee_commits: db::launch_fee_commits(0, 2),
            close_commits: db::launch_close_commits(0, 2),
            opened_at: 10,
            ..DefiBook::default()
        };
        assert!(book.is_open(), "CALIBRATION: the fixture's pool is open");
        let (pk, sk) = crate::epoch_release::test_epoch_keypair();
        let mut host = TestHost { book: book.clone(), events: Vec::new(), epoch: (pk, sk), published: Vec::new(), expires: Vec::new(), slots: Vec::new(), stale_slots: false, at: 10, at_ms: 1_000 };
        let mut lane = DefiLane::new(None, None);
        let mut out = Vec::new();
        // a finished share of THIS batch: submitted, and the batch's share is marked sent (member 0 is not batch 1's builder: 1 mod 2)
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Some((Vec::new(), Vec::new(), Vec::new()))).expect("the worker's answer");
        lane.share_job = Some((1, rx));
        lane.cover_share_tick(&mut host, &book, 0, &mut out);
        assert_eq!((lane.share_job.is_none(), lane.share_sent), (true, Some(1)), "a finished share marks the batch's share sent");
        lane.cover_share_tick(&mut host, &book, 0, &mut out);
        assert!(lane.share_job.is_none(), "⛔ a second share was started for a batch whose share was sent");
        // a job left from another batch is dropped; a member with no cover window starts nothing
        let (_tx, rx) = std::sync::mpsc::channel::<Option<CoverShare>>();
        let next = DefiBook { batch: 3, ..book.clone() };
        lane.share_job = Some((1, rx));
        lane.cover_share_tick(&mut host, &next, 0, &mut out);
        assert!(lane.share_job.is_none(), "⛔ a job from another batch was kept");
        // a job whose worker is gone is dropped
        let (tx, rx) = std::sync::mpsc::channel::<Option<CoverShare>>();
        drop(tx);
        lane.share_job = Some((3, rx));
        lane.cover_share_tick(&mut host, &next, 0, &mut out);
        assert!(lane.share_job.is_none(), "⛔ a job whose worker is gone was kept");
        // the builder proves no share; a closed batch takes none
        let (_tx, rx) = std::sync::mpsc::channel::<Option<CoverShare>>();
        lane.share_job = Some((3, rx));
        lane.cover_share_tick(&mut host, &next, 1, &mut out);
        assert!(lane.share_job.is_some(), "the batch's builder (3 mod 2 = 1) leaves the lane's job alone: it proves no share");
        host.at = 10 + db::BATCH_STEPS;
        lane.share_job = None;
        lane.share_sent = None;
        lane.cover_share_tick(&mut host, &book, 0, &mut out);
        assert!(lane.share_job.is_none() && lane.share_sent.is_none(), "⛔ a share was started for a batch closed to slots");
        assert!(out.is_empty(), "an empty share submits nothing");
    }

    #[test]
    fn a_batch_past_its_window_is_expired_by_any_node_and_one_within_it_is_not() {
        let book = DefiBook {
            roster: vec![[7u8; 32]],
            eks: vec![vec![1u8; 4]],
            pool_commits: vec![Default::default()],
            fee_commits: db::launch_fee_commits(0, 1),
            // FIXTURE-DEFECT (lane eco, 2026-12-07): an open book carries one close commit a custodian (DefiBook::is_open, since
            // 61d3483d1 on 11-15); the launch fills them (defi_launch.rs: db::launch_close_commits), this fixture never did, so its
            // book was never open and the pin stood red from 11-15 (pins11-keep.log: "the fixture's pool is open").
            // TWO-PARTY-REVIEWED: the book now matches what the launch builds; the expiry rule and every assertion are unchanged.
            close_commits: db::launch_close_commits(0, 1),
            t: 0,
            slotted: true,
            opened_ms: 1_000,
            ..DefiBook::default()
        };
        assert!(book.is_open(), "the fixture's pool is open");
        let closed = db::BATCH_STEPS;
        let end_ms = 1_000 + db::EXPIRE_MS;
        let (pk, sk) = crate::epoch_release::test_epoch_keypair();
        let mut host = TestHost { book: book.clone(), events: Vec::new(), epoch: (pk, sk), published: Vec::new(), expires: Vec::new(), slots: Vec::new(), stale_slots: false, at: closed, at_ms: end_ms - 1 };
        let mut lane = DefiLane::new(None, None);
        lane.tick(&mut host, 0);
        assert!(host.expires.is_empty(), "one millisecond inside the window nothing is published");
        host.at_ms = end_ms;
        lane.tick(&mut host, 0);
        assert_eq!(host.expires.len(), 1, "at the window's end the node publishes the expiry");
        assert!(host.expires[0].verdict(&book, closed, end_ms).is_ok(), "and the door takes what it published");
        lane.tick(&mut host, 0);
        assert_eq!(host.expires.len(), 1, "once, not every tick");
        host.at = closed + EXPIRE_RESEND_STEPS;
        lane.tick(&mut host, 0);
        assert_eq!(host.expires.len(), 2, "an expiry that has not landed goes again");
        let tampered = db::DefiExpireTx { pair: book.pair, batch: book.batch + 1, leaves: Vec::new() };
        assert!(tampered.verdict(&book, closed, end_ms).is_err(), "an expiry for another batch is refused");
        assert!(host.expires[0].verdict(&DefiBook { opened_ms: 0, ..book.clone() }, closed, end_ms).is_err(), "never before the open is stamped");
    }

    /// ⭐⭐ FOUR CUSTODIAN LANES SETTLE A BATCH OVER GOSSIP AND A FORGER IS IGNORED: a launch pool dealt to four custodians, two
    /// buys whose sealed shares reach each custodian only as the blocks' events carried them; every lane ticks, every lane
    /// message goes through the others' `on_msg` (gossip: everyone gets everything), each custodian's engine runs on its own
    /// thread — and every lane publishes the SAME settlement, which passes the verdict. A forger gossiping handshakes (AHEAD of
    /// custodian 2's own), confirmations, engine messages and parts in custodian 2's name is ignored: its handshake is only a
    /// candidate no one confirms, and its tags fail under the pair keys it cannot compute.
    #[test]
    fn br15_four_custodian_lanes_settle_a_batch_over_gossip_and_a_forger_is_ignored() {
        let n = 4usize;
        let kems: Vec<(Vec<u8>, Vec<u8>)> = (0..n).map(|_| crate::pqkem::keypair()).collect();
        let eks: Vec<Vec<u8>> = kems.iter().map(|k| k.0.clone()).collect();
        let states = dcu::deal_pool([3_000_000, 1_000_000, 0, 0], n, 1, &[71; 32]);
        let (pk, _) = crate::epoch_release::test_epoch_keypair();
        let mut book = DefiBook {
            roster: eks.iter().map(|k| crate::defi_launch::custody_id(k)).collect(),
            eks: eks.clone(),
            t: 1,
            pool_commits: states.iter().map(CustodianState::commit).collect(),
            fee_commits: states.iter().map(CustodianState::fee_commit).collect(),
            // FIXTURE-DEFECT (lane eco, 2026-12-07): the custodians' close commits, as defi_custody.rs and defi_acceptance_tests.rs
            // fixtures build them; without them DefiBook::is_open is false, no lane takes its seat (defi_lane.rs me_index), and the
            // pin waited its 900 s and failed (pins11-keep.log). TWO-PARTY-REVIEWED: every assertion below is unchanged.
            close_commits: states.iter().map(CustodianState::close_commit).collect(),
            // the batch's slots applied (the events below are what they carried)
            slotted: true,
            ..DefiBook::default()
        };
        let mut events = Vec::new();
        for (k, a) in [25_000u64, 7_777].iter().enumerate() {
            let no_max = usdm_decider::br15_audit::ORDER_BUCKETS - 1;
            let (d, commits, epoch_ct, sealed, _proof, _change_note, _change_clue) =
                dcu::order_parts(0, false, &eks, 1, 0, &pk, *a, no_max, [0x0D, k as u64, 7, 7, 7, 7, 7, 7], [[k as u64 + 1; 8], [2; 8], [3; 8]], [4; 8], 0, &[72 + k as u8; 32]).expect("deals");
            book.orders.push(BookOrder { amount_commit: d.amount_commit(), limit_commit: d.limit_commit(), share_commits: commits });
            events.push(DefiEvent::Order { batch: 0, index: k as u32, epoch: 0, epoch_ct, sealed });
        }
        let mut hosts: Vec<TestHost> =
            (0..n).map(|_| TestHost { book: book.clone(), events: events.clone(), epoch: crate::epoch_release::test_epoch_keypair(), published: Vec::new(), expires: Vec::new(), slots: Vec::new(), stale_slots: false, at: db::BATCH_STEPS + 1, at_ms: 0 }).collect();
        let _ = &hosts[0].epoch;
        let mut lanes: Vec<DefiLane> = (0..n).map(|i| DefiLane::with_state(kems[i].clone(), states[i].clone())).collect();
        // the forger: its own keys, speaking as custodian 2
        let (forger_ek, _) = crate::pqkem::keypair();
        let forged_cts: Vec<(u32, Vec<u8>)> = (0..n as u32).filter(|j| *j != 2).filter_map(|j| crate::pqkem::encapsulate(&eks[j as usize]).map(|(_, ct)| (j, ct))).collect();
        let _ = forger_ek;
        let t0 = std::time::Instant::now();
        let mut now = 1u64;
        while hosts.iter().any(|h| h.published.is_empty()) && t0.elapsed() < std::time::Duration::from_secs(900) {
            // the forger's gossip rides AHEAD of the honest gossip, every round (it races custodian 2's handshake)
            let mut wire = vec![
                DefiMpcMsg::Hello { batch: 0, from: 2, cts: forged_cts.clone(), copy: 0 },
                DefiMpcMsg::Confirm { batch: 0, from: 2, to: 0, tag: [0x77; TAG] },
                DefiMpcMsg::Data { batch: 0, from: 2, to: 0, seq: 0, body: vec![0x5A; 32 * 3 + TAG], copy: 0 },
                DefiMpcMsg::Part { batch: 0, from: 2, part: vec![1, 2, 3], tags: (0..n as u32).map(|j| (j, [0u8; TAG])).collect(), copy: 0 },
            ];
            for (lane, host) in lanes.iter_mut().zip(hosts.iter_mut()) {
                wire.extend(lane.tick(host, now));
            }
            for m in &wire {
                let bytes = m.encode().expect("encodes");
                let m = DefiMpcMsg::decode(&bytes).expect("one canonical encoding");
                for lane in &mut lanes {
                    lane.on_msg(&m);
                }
            }
            now += 50;
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(hosts.iter().all(|h| !h.published.is_empty()), "⛔ the custodians did not settle within 900 s");
        let first = &hosts[0].published[0];
        assert!(hosts.iter().all(|h| h.published[0] == *first), "⛔ the custodians built different settlements");
        assert_eq!(first.verdict(&book), Ok(first.leaves.clone()), "⛔ the gossiped settlement fails the verdict");
        assert_eq!(first.tick, crate::defi_clear::rule_tick(3_000_000, 1_000_000 + 25_000 + 7_777), "the tick is the rule's");
        assert!(first.excluded.is_empty(), "⛔ an honest order was complained of");
        eprintln!("[br15-lane] four custodian lanes settled batch 0 over gossip in {:.1} s (tick {})", t0.elapsed().as_secs_f64(), first.tick);
    }

    /// An EarnEpoch test host: every pair's book and the EarnEpoch chunks a lane publishes, over [`TestHost`]'s seams.
    struct EpochHost {
        inner: TestHost,
        books: Vec<DefiBook>,
        epochs: Vec<db::DefiEarnEpochTx>,
    }
    impl DefiHost for EpochHost {
        fn book(&self) -> DefiBook {
            self.books[0].clone()
        }
        fn books(&self) -> Vec<DefiBook> {
            self.books.clone()
        }
        fn publish_epoch(&mut self, t: &db::DefiEarnEpochTx) -> bool {
            self.epochs.push(t.clone());
            true
        }
        fn score(&self) -> u64 {
            self.inner.score()
        }
        fn chain_ms(&self) -> u64 {
            self.inner.chain_ms()
        }
        fn drain_defi_events(&mut self) -> Vec<DefiEvent> {
            Vec::new()
        }
        fn epoch_keys(&self, epoch: u64) -> Option<(crate::epoch_key::EpochPublicKey, crate::epoch_key::EpochSecretKey)> {
            self.inner.epoch_keys(epoch)
        }
        fn publish_settle(&mut self, t: &DefiSettleTx) -> bool {
            self.inner.publish_settle(t)
        }
        fn bonded_custody(&self) -> Vec<Vec<u8>> {
            self.books[0].eks.clone()
        }
        fn publish_handover(&mut self, t: &crate::defi_handover::DefiHandoverTx) -> bool {
            self.inner.publish_handover(t)
        }
        fn drain_intake(&mut self) -> Vec<(bool, Vec<u8>)> {
            Vec::new()
        }
        fn seal_epoch(&self) -> Option<(u64, crate::epoch_key::EpochPublicKey)> {
            None
        }
        fn epoch_anchor_info(&self) -> Option<(u64, crate::spend_frontier::Digest4, crate::spend_frontier::PoseidonSpendFrontier)> {
            None
        }
        fn cover_books(&self, k: usize, ao: u64, ar: crate::spend_frontier::Digest4, af: &crate::spend_frontier::PoseidonSpendFrontier) -> Vec<([u8; 32], crate::member_witness::MemberWitnessBook)> {
            self.inner.cover_books(k, ao, ar, af)
        }
        fn slot_live(&self, carrier: &[u8], tuple: &[u8], leaf_commit: [u64; 8], nf: [u64; 8], tag_epoch: u64) -> bool {
            self.inner.slot_live(carrier, tuple, leaf_commit, nf, tag_epoch)
        }
        fn publish_slots(&mut self, t: &db::DefiSlotsTx) -> SlotsPooled {
            self.inner.publish_slots(t)
        }
    }

    /// ⛔ A-F316 (MEASURED netsim `ui-live-coin-swaps`, 959deb86b, 2026-12-10): pair 0 closed its income window, the EarnEpoch
    /// was due, and every custodian's run stopped at once — "this custodian's closed lines are not the book's window awaiting its
    /// raise" — because `run_epoch_party` spelled "this pair's window awaits the raise" a second way (`closed == raise + 1`) and
    /// an EMPTY pair (A-F306, `closed == raise`) fails that spelling while `epoch_due` and the fold's door count it closed. The
    /// stopped run then stayed on the lane with the due raise's number, so no run began again: no raise, no deposit batch, no
    /// Earn for the rest of the run. Here four custodian EarnEpoch lanes over gossip, over a closed pair and an empty pair:
    /// (1) lines the books do not commit to stop every run (CALIBRATION: the refusal is real); (2) inside the resend interval no
    /// run begins again; (3) with the true lines, past it, every lane begins again and publishes ONE EarnEpoch every node's
    /// verdict closes. RED on the code before at (1)→(3) (the stopped run is never dropped) and, with the restart alone, at (3)
    /// (the empty pair refuses its own raise).
    #[test]
    fn af316_an_earn_epoch_run_that_stopped_begins_again_and_raises_a_closed_pair_beside_an_empty_one() {
        let n = 4usize;
        let kems: Vec<(Vec<u8>, Vec<u8>)> = (0..n).map(|_| crate::pqkem::keypair()).collect();
        let eks: Vec<Vec<u8>> = kems.iter().map(|k| k.0.clone()).collect();
        let states = dcu::deal_pool([3_000_000, 1_000_000, 0, 0], n, 1, &[73; 32]);
        let mut b0 = DefiBook {
            roster: eks.iter().map(|k| crate::defi_launch::custody_id(k)).collect(),
            eks: eks.clone(),
            t: 1,
            pool_commits: states.iter().map(CustodianState::commit).collect(),
            fee_commits: states.iter().map(CustodianState::fee_commit).collect(),
            // the launch hour's window: closed with nothing in it (every closed line the public zero)
            close_commits: db::launch_close_commits(0, n),
            ..DefiBook::default()
        };
        b0.raised = 0;
        // the empty pairs open beside pair 0 before it closes its window, and never close one (A-F306: closed == raise)
        let mut books: Vec<DefiBook> = (0..db::PAIRS).map(|p| if p == 0 { b0.clone() } else { db::empty_book(p, &b0, 0) }).collect();
        books[0].closed = 1; // pair 0 closes its window by its settlement
        let b0 = books[0].clone();
        assert!(books[0].is_open() && books[1..].iter().all(|b| b.zero_lines && b.closed == 0), "PRECONDITION: a closed funded pair beside empty ones at closed == raise");
        assert_eq!(db::epoch_due(&books), Some(0), "PRECONDITION: the raise is due (one rule: closed_for_raise)");
        let lines_of = |i: usize, wrong: bool| -> Vec<Option<([Word; ba::CLOSE_LINES], [Fa4; 4])>> {
            (0..db::PAIRS)
                .map(|p| {
                    let mut l = [[0u64; 4]; ba::CLOSE_LINES];
                    if wrong {
                        l[0][0] = 1;
                    }
                    Some((l, ba::launch_close_salt(p, i)))
                })
                .collect()
        };
        let base = TestHost {
            book: b0.clone(),
            events: Vec::new(),
            epoch: crate::epoch_release::test_epoch_keypair(),
            published: Vec::new(),
            expires: Vec::new(),
            slots: Vec::new(),
            stale_slots: false,
            at: 0,
            at_ms: 0,
        };
        let mut hosts: Vec<EpochHost> = (0..n)
            .map(|_| EpochHost {
                inner: TestHost { epoch: crate::epoch_release::test_epoch_keypair(), events: Vec::new(), published: Vec::new(), expires: Vec::new(), slots: Vec::new(), book: base.book.clone(), ..base },
                books: books.clone(),
                epochs: Vec::new(),
            })
            .collect();
        let mut lanes: Vec<DefiLane> = (0..n)
            .map(|i| {
                let mut l = DefiLane::new(None, Some(kems[i].clone()));
                l.pair = db::PAIRS;
                l.set_epoch_lines(lines_of(i, true));
                l
            })
            .collect();
        let gossip = |lanes: &mut Vec<DefiLane>, hosts: &mut Vec<EpochHost>, now: u64| {
            let mut wire = Vec::new();
            for (lane, host) in lanes.iter_mut().zip(hosts.iter_mut()) {
                wire.extend(lane.tick(host, now));
            }
            for m in &wire {
                let m = DefiMpcMsg::decode(&m.encode().expect("encodes")).expect("one canonical encoding");
                for lane in lanes.iter_mut() {
                    lane.on_msg(&m);
                }
            }
        };
        // (1) lines the books do not commit to: every custodian's run stops, and the lane drops it
        let t0 = std::time::Instant::now();
        let mut now = 1u64;
        while lanes.iter().any(|l| l.epoch_retry_at == 0) && t0.elapsed() < std::time::Duration::from_secs(60) {
            gossip(&mut lanes, &mut hosts, now);
            now += 50;
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            lanes.iter().all(|l| l.epoch_retry_at == EXPIRE_RESEND_STEPS && l.run.is_none()),
            "⛔ A-F316: an EarnEpoch run that stopped stays on the lane (its raise number never changes), so no run begins again"
        );
        assert!(hosts.iter().all(|h| h.epochs.is_empty()), "CALIBRATION: lines the books do not commit to raise nothing");
        // (2) inside the resend interval nothing begins
        for lane in &mut lanes {
            lane.set_epoch_lines(lines_of(lanes_index(lane, &kems), false));
        }
        for h in &mut hosts {
            h.inner.at = EXPIRE_RESEND_STEPS - 1;
        }
        gossip(&mut lanes, &mut hosts, now);
        assert!(lanes.iter().all(|l| l.run.is_none()), "a stopped raise waits one resend interval before it begins again");
        // (3) past it, with the true lines: every lane begins again and the raise is published
        for h in &mut hosts {
            h.inner.at = EXPIRE_RESEND_STEPS;
        }
        while hosts.iter().any(|h| h.epochs.is_empty()) && t0.elapsed() < std::time::Duration::from_secs(80) {
            gossip(&mut lanes, &mut hosts, now);
            now += 50;
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            hosts.iter().all(|h| !h.epochs.is_empty()),
            "⛔ A-F316: no EarnEpoch over a closed pair beside an empty one (the run refused the empty pair's raise, or never began again)"
        );
        let last = hosts[0].epochs.last().expect("published").clone();
        assert!(hosts.iter().all(|h| h.epochs.last() == Some(&last)), "every custodian builds the same EarnEpoch");
        // the chunks one lane published, in order of their first part, make the whole EarnEpoch
        let mut by_first = BTreeMap::new();
        for c in hosts[0].epochs.iter().filter(|c| c.raise == last.raise) {
            by_first.insert(c.first, c.parts.clone());
        }
        let whole = db::DefiEarnEpochTx { parts: by_first.into_values().flatten().collect(), first: 0, ..last.clone() };
        assert!(whole.closes(), "the published chunks carry every custodian's part");
        assert_eq!(whole.raise, 0, "the raise the books await");
        assert_eq!(whole.verdict(&books), Ok(true), "⛔ the EarnEpoch the lanes published fails every node's verdict");
        eprintln!("[af316] four EarnEpoch lanes stopped, began again and raised a closed and an empty pair in {:.1} s", t0.elapsed().as_secs_f64());
    }

    fn lanes_index(lane: &DefiLane, kems: &[(Vec<u8>, Vec<u8>)]) -> usize {
        kems.iter().position(|k| lane.kem.as_ref().is_some_and(|m| m.0 == k.0)).expect("a lane of the roster")
    }

    /// A custodian whose confirmation was lost after its own engine started answers the peer's repeated handshake with it
    /// again, so the peer starts too and both publish the batch's settlement (TCP's shape: a repeated SYN gets the SYN-ACK
    /// again).
    /// CHAIN-OBJECT: what the pin reads is each lane's PUBLISHED `DefiSettleTx` — the object a block carries and every
    /// node's fold verdict decides; no lane moves value here.
    /// MEASURED 2026-11-09, real nodes: pair 0's batch 2 closed after 2,340 s — one custodian "1 engine message sent, 0
    /// placed from peers", the other never started — while a slow Tor writer shed Payout-class pages.
    /// CALIBRATION in the same pin: with custodian 0's confirmations to 1 lost for good, nothing is published (the loss is
    /// real and fatal); losing only those sent before custodian 0's engine started is what the real nodes did.
    #[test]
    fn a_lost_confirmation_is_sent_again_when_the_peer_handshakes_again() {
        let n = 2usize;
        let kems: Vec<(Vec<u8>, Vec<u8>)> = (0..n).map(|_| crate::pqkem::keypair()).collect();
        let eks: Vec<Vec<u8>> = kems.iter().map(|k| k.0.clone()).collect();
        let states = dcu::deal_pool([3_000_000, 1_000_000, 0, 0], n, 0, &[81; 32]);
        let book = DefiBook {
            roster: eks.iter().map(|k| crate::defi_launch::custody_id(k)).collect(),
            eks: eks.clone(),
            t: 0,
            pool_commits: states.iter().map(CustodianState::commit).collect(),
            fee_commits: states.iter().map(CustodianState::fee_commit).collect(),
            // FIXTURE-DEFECT (lane eco, 2026-12-07): the custodians' close commits (see the four-lane pin above); without them the
            // book was never open and neither engine started ("the peer never started", pins11-keep.log). TWO-PARTY-REVIEWED.
            close_commits: states.iter().map(CustodianState::close_commit).collect(),
            slotted: true,
            ..DefiBook::default()
        };
        // runs the two lanes; `lost(m, started0)` drops a message before it reaches anyone
        let run = |lost: &dyn Fn(&DefiMpcMsg, bool) -> bool, iters: usize| -> bool {
            let mut hosts: Vec<TestHost> = (0..n)
                .map(|_| TestHost { book: book.clone(), events: Vec::new(), epoch: crate::epoch_release::test_epoch_keypair(), published: Vec::new(), expires: Vec::new(), slots: Vec::new(), stale_slots: false, at: db::BATCH_STEPS + 1, at_ms: 0 })
                .collect();
            let mut lanes: Vec<DefiLane> = (0..n).map(|i| DefiLane::with_state(kems[i].clone(), states[i].clone())).collect();
            let mut now = 1u64;
            // ⛔ THE STEPS ARE A FLOOR, NOT THE VERDICT. The engines are real threads doing the MPC's arithmetic, so on a loaded
            // machine they take longer in WALL time while the lanes' clock above advances by steps. MEASURED 2026-11-10 (load
            // 204-300): both engines ran — "81 engine message(s) sent, 81 placed from peers" on each lane, so the lost confirmation
            // HAD been sent again — and were still computing when 60,000 steps ran out, and the pin read "the peer never started".
            // The run therefore goes on while either lane still places messages from its peer, and ends when both published, or
            // once nothing new was placed for STALL of wall time past the floor. The calibration case still ends: a peer that
            // never starts places nothing.
            const STALL: std::time::Duration = std::time::Duration::from_secs(300);
            let (mut last_placed, mut last_move) = (0u64, std::time::Instant::now());
            let mut step = 0usize;
            loop {
                if hosts.iter().all(|h| !h.published.is_empty()) {
                    return true;
                }
                let placed: u64 = lanes.iter().filter_map(|l| l.run.as_ref()).map(|r| r.placed).sum();
                if placed != last_placed {
                    (last_placed, last_move) = (placed, std::time::Instant::now());
                }
                if step >= iters && last_move.elapsed() > STALL {
                    break;
                }
                step += 1;
                let mut wire = Vec::new();
                for (lane, host) in lanes.iter_mut().zip(hosts.iter_mut()) {
                    wire.extend(lane.tick(host, now));
                }
                let started0 = lanes[0].run.as_ref().is_some_and(|r| r.started);
                for m in wire.iter().filter(|m| !lost(m, started0)) {
                    let m = DefiMpcMsg::decode(&m.encode().expect("encodes")).expect("one canonical encoding");
                    for lane in &mut lanes {
                        lane.on_msg(&m);
                    }
                }
                now += 50;
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            hosts.iter().all(|h| !h.published.is_empty())
        };
        let zero_to_one = |m: &DefiMpcMsg| matches!(m, DefiMpcMsg::Confirm { from: 0, to: 1, .. });
        assert!(
            !run(&|m, _| zero_to_one(m), 2_000),
            "CALIBRATION: with every confirmation from custodian 0 to 1 lost, nothing may be published (else the pin proves nothing)"
        );
        assert!(
            run(&|m, started0| zero_to_one(m) && !started0, 60_000),
            "⛔ custodian 0's confirmation was lost before its engine started and was never sent again: the peer never started"
        );
    }

    /// The re-send timer follows the measured round trip (RFC 6298), never the fixed first guess. CALIBRATION: before any
    /// sample the wait is the 5 s floor — the value that re-sent every message ~4× on a 100 s round trip.
    #[test]
    fn the_resend_wait_follows_the_measured_round_trip() {
        let mut r = Rto::new();
        assert_eq!(r.rto_ms, HELLO_RESEND_MS, "CALIBRATION: no sample yet, the floor");
        r.sample(100_000);
        assert_eq!(r.rto_ms, (100_000 + 4 * 50_000).min(RTO_MAX_MS), "first sample: SRTT + 4·(R/2), held at the maximum");
        for _ in 0..40 {
            r.sample(100_000);
        }
        assert!(r.rto_ms >= 100_000 && r.rto_ms < 110_000, "a steady 100 s round trip waits just over 100 s, not 5 s: {}", r.rto_ms);
        r.backoff();
        assert!(r.rto_ms >= 200_000, "a timeout doubles the wait");
        r.collapse();
        assert!(r.rto_ms < 110_000, "a new acknowledgement collapses the backoff to the estimate");
        for _ in 0..120 {
            r.sample(1_000);
        }
        assert_eq!(r.rto_ms, HELLO_RESEND_MS, "a fast link is held at the floor, never below it");
        for _ in 0..10 {
            r.backoff();
        }
        assert_eq!(r.rto_ms, RTO_MAX_MS, "the backoff stops at the maximum");
    }

    /// ⭐ MEASURED 2026-11-09 (launch_trade.py round 18, real nodes): one custodian re-folded two records, its fold replayed batch
    /// 8's close after the XMR buy's order for batch 9 had moved into its file, the replay emptied the file, batch 9 ran with no
    /// share of the order, and 1 XMR came back refunded. The file applies the chain's events once each, by their keys.
    #[test]
    fn a_replayed_close_or_order_never_drops_or_doubles_a_filed_order() {
        let mut lane = DefiLane::new(None, None);
        // the book a lane reads is the chain's AFTER the blocks that carried these events: its open batch is never behind them
        let book = DefiBook { batch: 12, ..DefiBook::default() };
        let order = |batch: u64, index: u32, tag: u8| DefiEvent::Order { batch, index, epoch: 7, epoch_ct: vec![tag; 4], sealed: vec![vec![tag; 8]] };
        lane.absorb(vec![DefiEvent::Closed { batch: 7 }], &book, 0);
        assert_eq!(lane.file.batch, 8, "CALIBRATION: a close opens the next batch");
        lane.absorb(vec![order(9, 0, 0xA1), DefiEvent::Closed { batch: 8 }], &book, 0);
        assert_eq!((lane.file.batch, lane.file.orders.len(), lane.file.queued.len()), (9, 1, 0), "CALIBRATION: an order placed while batch 8 cleared is batch 9's once 8 closes");
        // a re-fold walks batch 8's settlement again
        lane.absorb(vec![DefiEvent::Closed { batch: 8 }], &book, 0);
        assert_eq!((lane.file.batch, lane.file.orders.len()), (9, 1), "⛔ a replayed close dropped an order this custodian already holds");
        // ...and the order's slots, and a stale order of the batch that closed
        lane.absorb(vec![order(9, 0, 0xA1), order(8, 3, 0xB2)], &book, 0);
        assert_eq!((lane.file.batch, lane.file.orders.len(), lane.file.queued.len()), (9, 1, 0), "⛔ a replayed order was filed twice, or a stale one moved the file back");
        // a re-fold that put another order's slots first renumbers this one
        lane.absorb(vec![order(9, 1, 0xA1)], &book, 0);
        assert_eq!(lane.file.orders.iter().map(|o| o.0).collect::<Vec<_>>(), vec![1], "⛔ a renumbered order kept its old index or was filed twice");
        // a lane that missed closes takes the batch the chain names
        lane.absorb(vec![order(12, 0, 0xC3)], &book, 0);
        assert_eq!((lane.file.batch, lane.file.orders.len()), (12, 1), "a lane that missed closes files the batch the chain names");
        lane.absorb(vec![DefiEvent::Closed { batch: 11 }], &book, 0);
        assert_eq!((lane.file.batch, lane.file.orders.len()), (12, 1), "⛔ a late close of an older batch dropped the open batch's order");
    }

    /// ⭐⭐ S1c (MEASURED 2026-11-28, the live testnet origin): a custodian's file left by an earlier chain at batch 102 made every
    /// order of this chain's batches 1..101 a "replay"; the founding custodian held no share of any order and the SAT market never
    /// settled. A file ahead of the chain's book follows the book, and the book's own orders are filed from then on. RED before the
    /// fix: the order of batch 43 was dropped as a replay (0 filed).
    /// TWO-PARTY-REVIEWED: the two sides here are this custodian's FILE (a cache) and the CHAIN'S BOOK (the source) on one node;
    /// the cross-custodian settlement this unblocks is pinned by `br15_four_custodian_lanes_settle_a_batch_over_gossip_and_a_forger_is_ignored`
    /// and proven on real nodes by the SAT-market checks.
    #[test]
    fn a_file_left_by_another_chain_follows_the_books_batch_and_files_its_orders() {
        let mut lane = DefiLane::new(None, None);
        lane.file.batch = 102;
        lane.file.orders.push((0, 7, vec![0xEE; 4], vec![0xEE; 8])); // another chain's order
        let book = DefiBook { batch: 43, ..DefiBook::default() };
        let order = DefiEvent::Order { batch: 43, index: 2, epoch: 7, epoch_ct: vec![0xA1; 4], sealed: vec![vec![0xA1; 8]] };
        lane.absorb(vec![order], &book, 0);
        assert_eq!(lane.file.batch, 43, "⛔ the file kept another chain's batch number");
        assert_eq!(lane.file.orders.len(), 1, "⛔ the book's order was dropped as a replay, or another chain's order was kept");
        assert_eq!(lane.file.orders[0].0, 2, "the filed order is the book's own");
        // and the next close moves it on as on any chain
        lane.absorb(vec![DefiEvent::Closed { batch: 43 }], &DefiBook { batch: 44, ..DefiBook::default() }, 0);
        assert_eq!(lane.file.batch, 44, "a close after the reset opens the next batch");
    }

    /// ⭐ A-F296 (MEASURED netsim `ui-live-coin-swaps`, 71c16cf9b, 2026-12-10): a fold reorg took pair 0's batch-5 settlement back
    /// off the chain (22 records left the spine); the custodian's file, already at batch 6 with the shares that settlement left,
    /// was reset to the book's batch 5 but KEPT those shares, so every audit it made of that pool was refused ("a custodian's
    /// audit does not verify") and the BTC→SAT swap never paid. Here, through `absorb` as the lane runs it: the settlement folds
    /// (the custodian adopts its run's state), the reorg moves the book back (the custodian takes back the state the book commits
    /// to), the same settlement folds again (it moves forward again). RED before the fix: after the reorg it held the undone state.
    /// TWO-PARTY-REVIEWED: the two sides are this custodian's FILE (a cache) and the CHAIN'S BOOK (the source) on one node, as in
    /// the S1c pin above; the peer's refusal of an audit made over the wrong shares is pinned by `chunk_verdict`'s audit door
    /// (`br15_a_settlement_that_misprices_or_inflates_is_refused_on_every_node`) and the whole flow by the netsim coin-swaps proof.
    #[test]
    fn af296_a_reorg_that_undoes_a_settlement_gives_the_custodian_back_the_shares_the_book_commits_to() {
        let s0 = dcu::deal_pool([1_000_000, 2_000_000, 0, 0], 1, 0, &[0x96; 32]).remove(0);
        let s1 = dcu::deal_pool([1_000_100, 1_999_800, 0, 0], 1, 0, &[0x97; 32]).remove(0);
        let book_at = |s: &CustodianState, batch: u64| DefiBook {
            batch,
            pool_commits: vec![s.commit()],
            fee_commits: vec![s.fee_commit()],
            close_commits: vec![s.close_commit()],
            ..DefiBook::default()
        };
        let mut lane = DefiLane::new(None, None);
        lane.file.me = Some(s0.clone());
        lane.file.batch = 5;
        lane.file.next = Some((5, s1.clone())); // this custodian's run for batch 5 left s1
        lane.absorb(vec![DefiEvent::Closed { batch: 5 }], &book_at(&s1, 6), 0);
        assert_eq!((lane.file.batch, lane.file.me.as_ref()), (6, Some(&s1)), "the folded settlement is adopted");
        // the reorg: batch 5's settlement leaves the chain, the book is back at batch 5 committing to s0
        lane.absorb(Vec::new(), &book_at(&s0, 5), 0);
        assert_eq!(lane.file.batch, 5, "the file follows the book's batch");
        assert_eq!(lane.file.me.as_ref(), Some(&s0), "⛔ A-F296: after the reorg the custodian holds shares the book does not commit to");
        // the same settlement folds again on the new branch: the book commits to s1 again
        lane.absorb(vec![DefiEvent::Closed { batch: 5 }], &book_at(&s1, 6), 0);
        assert_eq!((lane.file.batch, lane.file.me.as_ref()), (6, Some(&s1)), "⛔ the re-folded settlement's state was not taken again");
        // a batch that EXPIRES (the book's commitments unchanged) keeps the state the book names
        lane.absorb(vec![DefiEvent::Closed { batch: 6 }], &book_at(&s1, 7), 0);
        assert_eq!((lane.file.batch, lane.file.me.as_ref()), (7, Some(&s1)), "an expiry keeps the book's state");
        // the one decider, read directly: the undo state comes back when the book commits to it, and goes forward again
        assert_eq!(lane.file.prev.as_ref(), Some(&s0), "CALIBRATION: the state before the last adoption is kept as undo");
        assert!(lane.file.follow_book(&mut lane.undo, &book_at(&s0, 7), 0), "the book committing to the undo state is followed");
        assert_eq!((lane.file.me.as_ref(), lane.file.prev.as_ref()), (Some(&s0), Some(&s1)), "the undo state is taken back, and kept as undo");
        assert!(lane.file.follow_book(&mut lane.undo, &book_at(&s1, 7), 0), "and forward again");
        assert_eq!(lane.file.me.as_ref(), Some(&s1));
        let stranger = dcu::deal_pool([5, 5, 0, 0], 1, 0, &[0x98; 32]).remove(0);
        assert!(!lane.file.follow_book(&mut lane.undo, &book_at(&stranger, 7), 0), "⛔ a book committing to no state this custodian holds was followed");
        assert_eq!((lane.file.me.as_ref(), lane.file.prev.as_ref()), (Some(&s1), Some(&s0)), "⛔ a book naming none moved the custodian's states");
    }

    /// ⛔ A-F313 (MEASURED netsim ui-live-coin-swaps 362719af7 and aab896f5c, 2026-12-10): a fold reorg took a pool's book back TWO
    /// settlements (batch 6 → 4), and with one undo state the custodian held nothing the book named and sat out every batch after.
    /// Three settlements are adopted (s0 → s1 → s2 → s3); a reorg back to s1 (two deep) and then to s0 (three deep) is followed,
    /// and forward again to s3; a book naming none moves nothing; the ring stays within `UNDO_KEEP` after many adoptions.
    /// TWO-PARTY-REVIEWED: the chain's book (what every node folds) against this custodian's cache of its states; the two-node
    /// proof is the netsim quick proof ui-live-coin-swaps (both custodians settle the hour's closing batch after the reorg).
    #[test]
    fn af313_a_reorg_several_settlements_deep_gives_the_custodian_back_the_shares_the_book_commits_to() {
        let st = |k: u8| dcu::deal_pool([1_000_000 + u64::from(k), 2_000_000, 0, 0], 1, 0, &[0xA0u8.wrapping_add(k); 32]).remove(0);
        let book_at = |s: &CustodianState| DefiBook {
            pool_commits: vec![s.commit()],
            fee_commits: vec![s.fee_commit()],
            close_commits: vec![s.close_commit()],
            ..DefiBook::default()
        };
        let (s0, s1, s2, s3) = (st(0), st(1), st(2), st(3));
        let mut lane = DefiLane::new(None, None);
        lane.file.me = Some(s0.clone());
        for (k, s) in [&s1, &s2, &s3].into_iter().enumerate() {
            lane.file.next = Some((k as u64, s.clone()));
            assert!(lane.file.follow_book(&mut lane.undo, &book_at(s), 0), "CONTROL: a folded settlement's state is adopted");
        }
        assert_eq!(lane.file.me.as_ref(), Some(&s3));
        assert!(lane.file.follow_book(&mut lane.undo, &book_at(&s1), 0), "⛔ A-F313: a reorg two settlements deep left the custodian with nothing the book names");
        assert_eq!(lane.file.me.as_ref(), Some(&s1));
        assert!(lane.file.follow_book(&mut lane.undo, &book_at(&s0), 0), "⛔ A-F313: a reorg three settlements deep left the custodian with nothing the book names");
        assert!(lane.file.follow_book(&mut lane.undo, &book_at(&s3), 0), "⛔ A-F313: the re-folded branch's newest state was lost on the way back");
        assert_eq!(lane.file.me.as_ref(), Some(&s3));
        let stranger = st(99);
        assert!(!lane.file.follow_book(&mut lane.undo, &book_at(&stranger), 0), "⛔ a book naming no held state was followed");
        assert_eq!(lane.file.me.as_ref(), Some(&s3), "⛔ a book naming none moved the custodian's state");
        for k in 10..(10 + 2 * UNDO_KEEP as u8) {
            lane.file.next = Some((u64::from(k), st(k)));
            assert!(lane.file.follow_book(&mut lane.undo, &book_at(&st(k)), 0));
        }
        assert!(lane.undo.len() <= UNDO_KEEP, "⛔ the undo ring grew past its bound: {}", lane.undo.len());
    }

    /// ⛔ A-F301 (MEASURED netsim `ui-live-coin-swaps`, 8b5620433, 2026-12-10, the standing line): run A settled batch 8 (the
    /// custodian adopted A's state), run B of the same batch finished after the close (next = B), and a fold reorg re-folded batch
    /// 8 with B's settlement in one tick; the replayed close was skipped, so the custodian kept A's shares while the book
    /// committed to B's, and both pairs sat out every batch from 9 on. Here, through `absorb` as the lane runs it.
    /// RED before the fix: after the replayed close the custodian still held A's shares.
    /// TWO-PARTY-REVIEWED: this custodian's FILE (a cache) and the CHAIN'S BOOK (the source) on one node, as in A-F296's pin; the
    /// peer's refusal of an audit over the wrong shares is `chunk_verdict`'s audit door, the whole flow the netsim coin-swaps proof.
    #[test]
    fn af301_a_batch_re_folded_with_another_settlement_moves_the_custodian_to_the_shares_the_book_commits_to() {
        let s0 = dcu::deal_pool([1_000_000, 2_000_000, 0, 0], 1, 0, &[0x96; 32]).remove(0);
        let a = dcu::deal_pool([1_000_100, 1_999_800, 0, 0], 1, 0, &[0x97; 32]).remove(0);
        let b = dcu::deal_pool([1_000_100, 1_999_800, 0, 0], 1, 0, &[0x98; 32]).remove(0);
        assert_ne!(a.commit(), b.commit(), "CALIBRATION: two runs of one batch leave different shares (their own salts)");
        let book_at = |s: &CustodianState, batch: u64| DefiBook {
            batch,
            pool_commits: vec![s.commit()],
            fee_commits: vec![s.fee_commit()],
            close_commits: vec![s.close_commit()],
            ..DefiBook::default()
        };
        let mut lane = DefiLane::new(None, None);
        lane.file.me = Some(s0.clone());
        lane.file.batch = 8;
        lane.file.next = Some((8, a.clone()));
        lane.absorb(vec![DefiEvent::Closed { batch: 8 }], &book_at(&a, 9), 0);
        assert_eq!((lane.file.batch, lane.file.me.as_ref()), (9, Some(&a)), "run A's settlement is adopted");
        lane.file.next = Some((8, b.clone())); // run B of batch 8 finished after the close
        // one tick: the reorg re-folded batch 8 with run B's settlement — the close arrives again, and the book commits to B
        lane.absorb(vec![DefiEvent::Closed { batch: 8 }], &book_at(&b, 9), 0);
        assert_eq!(lane.file.me.as_ref(), Some(&b), "⛔ A-F301: the custodian kept shares the book does not commit to");
        assert_eq!(lane.file.batch, 9, "the file stays at the book's open batch");
        assert!(lane.file.me.as_ref().is_some_and(|s| s.is_the_books(&book_at(&b, 9), 0)));
        // and with nothing to adopt (no held state is the book's) it holds what it has: the audit is refused on this pool only
        lane.absorb(Vec::new(), &book_at(&s0, 9), 0);
        assert!(lane.file.me.is_some(), "a book no held state matches leaves the file's shares in place");
    }

    /// ⛔ A-F299 (MEASURED netsim `ui-live-coin-swaps`, 55881c2e2, 2026-12-10): fold reorgs re-folded the BTC pool's book under
    /// the custodian's runs of batches 6 and 9 (batch 6's re-fold left no slot applied); the runs, kept by batch number alone,
    /// published audits of the old book, every node refused them, and nothing was sent again, so the pool held until expiry and
    /// the person's SAT never came. Here, through `keep_run` as the tick calls it: a run over the book it began on stands; a
    /// re-fold that moves what its audit reads drops it (an unslotted book begins none); a published settlement the book still
    /// waits on goes again `SETTLE_RESEND_STEPS` after it was pooled, and once, not every tick.
    /// RED on the rule before: the run outlived the re-fold (same batch number) and a published settlement never went again.
    /// TWO-PARTY-REVIEWED: the two sides are this custodian's run (a cache) and the chain's book (the source) on one node, as in
    /// A-F296's pin above; every node's door over the re-folded book is `chunk_verdict`, and the whole flow the netsim coin-swaps
    /// proof.
    #[test]
    fn af299_a_run_stands_only_over_the_book_it_began_on_and_an_unlanded_settlement_goes_again() {
        let book = DefiBook { batch: 5, slotted: true, slot_parts: 0b1111, pool_commits: vec![[1, 2, 3, 4]], opened_ms: 10, ..DefiBook::default() };
        let (mut lane, _tx) = running_lane([7u8; 32]);
        lane.run_inputs = Some(book.run_inputs());
        lane.keep_run(&book, 0, 100);
        assert_eq!(lane.run.as_ref().map(|r| r.batch), Some(5), "a run over the book it began on stands");
        // CALIBRATION: where and when the batch opened move under a re-fold without changing what the audit reads
        lane.keep_run(&DefiBook { opened_ms: 99, opened_at: 7, ..book.clone() }, 0, 101);
        assert!(lane.run.is_some(), "⛔ a re-fold that moved only the batch's opening stamps dropped the run");
        // the published settlement: stamped the tick it is seen published, due again SETTLE_RESEND_STEPS later, once
        lane.run.as_mut().expect("the run").published = true;
        lane.keep_run(&book, 0, 200);
        lane.keep_run(&book, 0, 200 + SETTLE_RESEND_STEPS - 1);
        assert!(lane.run.as_ref().expect("the run").published, "no copy goes again before the interval");
        lane.keep_run(&book, 0, 200 + SETTLE_RESEND_STEPS);
        assert!(!lane.run.as_ref().expect("the run").published, "⛔ A-F299: a settlement the book still waits on was never pooled again");
        assert!(!lane.run.as_ref().expect("the run").chunks_out, "a settlement none of whose parts the book holds goes whole");
        // the re-fold: the same batch, its slots not applied on the new branch (batch 6 in the run), and another pool commitment
        lane.keep_run(&DefiBook { slotted: false, slot_parts: 0, pool_commits: vec![[9, 9, 9, 9]], ..book.clone() }, 0, 300);
        assert!(lane.run.is_none(), "⛔ A-F299: a run outlived the re-fold of its book (its audit is refused at every node)");
        assert!(lane.run_inputs.is_none(), "the dropped run's book is forgotten with it");
        // another batch drops a run as before
        let (mut other, _tx2) = running_lane([7u8; 32]);
        other.run_inputs = Some(book.run_inputs());
        other.keep_run(&DefiBook { batch: 6, slotted: false, ..book.clone() }, 0, 400);
        assert!(other.run.is_none(), "a run of another batch is dropped");
    }

    /// ⛔ A-F300 (MEASURED netsim `ui-live-coin-swaps`, 9320199cc, 2026-12-10): the empty pools' custody runs published batch-0
    /// settlements the door refuses (an empty pool has no clearing tick: `defi_acceptance_tests::af300_…`), every node verified and
    /// refused each one, and A-F299's resend sent them again every interval. Here, through `settlement` as the tick reads it: a run
    /// whose agreed settlement the door refuses yields nothing to publish, now and on every later tick, and is judged once.
    /// RED on the code before: the refused settlement was handed to the publisher.
    /// TWO-PARTY-REVIEWED: the custodian's run (this lane) is one side, the door every node runs (`DefiSettleTx::verdict`, called
    /// here as the fold calls it) the other; the whole flow is the netsim coin-swaps proof.
    #[test]
    fn af300_a_settlement_the_door_refuses_is_never_handed_to_the_publisher() {
        let w: Word = [0; 4];
        let published = vec![(w, vec![w; ba::AUDIT_REPS], vec![w; ba::AUDIT_REPS]); ba::AUDIT_STATEMENTS];
        let part = CustodianPart { published, new_pool: [0; 4], new_fee: [0; 4], new_close: [0; 4], audit: Vec::new() };
        let book = DefiBook {
            batch: 5,
            roster: vec![[7u8; 32]],
            eks: vec![vec![1u8; 4]],
            pool_commits: vec![[1, 2, 3, 4]],
            fee_commits: db::launch_fee_commits(0, 1),
            close_commits: db::launch_close_commits(0, 1),
            slotted: true,
            slot_parts: 0b1111,
            ..DefiBook::default()
        };
        assert!(book.is_open(), "CALIBRATION: the fixture's pool is open");
        let (mut lane, _tx) = running_lane([7u8; 32]);
        let run = lane.run.as_mut().expect("the run");
        run.agreed = Some((0, false, 0, Vec::new(), vec![[0; 4]]));
        run.parts.insert(0, part);
        let t = lane.settlement(&book);
        assert!(t.is_none(), "⛔ A-F300: a settlement the door refuses was handed to the publisher");
        assert_eq!(lane.run.as_ref().and_then(|r| r.door), Some(false), "the door's refusal is kept on the run");
        assert!(lane.settlement(&book).is_none(), "⛔ a refused settlement came back on a later tick");
        // CALIBRATION: a settlement the door took is handed on (the judgment refuses only what the door refuses)
        let (mut later, _tx3) = running_lane([7u8; 32]);
        let run = later.run.as_mut().expect("the run");
        run.agreed = Some((0, false, 0, Vec::new(), vec![[0; 4]]));
        run.parts.insert(0, lane.run.as_ref().expect("the run").parts[&0].clone());
        run.door = Some(true);
        assert!(later.settlement(&book).is_some(), "a settlement the door took is handed to the publisher");
    }

    /// The lane's standing is said once per change: the same book twice says nothing new; a book whose slots applied is a new
    /// standing, kept as said.
    /// TWO-PARTY-REVIEWED: the book (the chain's side) against this custodian's own flags (the lane's side); a log line only.
    #[test]
    fn a_lanes_standing_is_said_once_each_time_it_changes() {
        let (mut lane, _tx) = running_lane([7u8; 32]);
        let book = DefiBook { batch: 3, roster: vec![[7u8; 32]], ..DefiBook::default() };
        let first = lane.say_standing(&book, 0);
        assert_eq!((first.batch, first.slotted, first.run, first.published), (3, false, true, false));
        assert_eq!(lane.said, Some(first), "the standing said is kept");
        assert_eq!(lane.say_standing(&book, 0), first, "the same book is the same standing");
        let slotted = DefiBook { slotted: true, slot_parts: 0b1111, ..book };
        let now = lane.say_standing(&slotted, 0);
        assert!(now.slotted && now.slot_parts == 0b1111 && now != first, "a book whose slots applied is a new standing");
        assert_eq!(lane.said, Some(now));
        assert!(now.line(0).contains("pair 0 standing: batch 3 · slots applied true"), "the line names the pair, batch and slots");
    }

    /// A lane whose run is past its handshake with custodian 1 (pair key `k`), and its engine's outbox — the send path alone.
    fn running_lane(k: [u8; 32]) -> (DefiLane, std::sync::mpsc::Sender<(usize, Vec<F255>)>) {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut lane = DefiLane::new(None, None);
        lane.me_index = Some(0);
        lane.run = Some(Run {
            batch: 5,
            ss_to: BTreeMap::new(),
            cts: Vec::new(),
            hello_sent_ms: 1,
            cand: BTreeMap::new(),
            keys: BTreeMap::from([(1, k)]),
            reconfirm: BTreeMap::new(),
            started: true,
            out_rx: Some(rx),
            in_tx: BTreeMap::new(),
            next_in: BTreeMap::new(),
            held_in: BTreeMap::new(),
            seq_out: BTreeMap::new(),
            unacked: BTreeMap::new(),
            my_part: None,
            timer_ms: None,
            rto: Rto::new(),
            copies: 1, // the handshake's copy came first
            ack_due: false,
            result: None,
            parts: BTreeMap::new(),
            agreed: None,
            epoch: None,
            eparts: BTreeMap::new(),
            eagreed: None,
            published: false,
            door: None,
            chunks_out: false,
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            started_ms: 0,
            placed: 0,
            sent_first: (0, 0),
            sent_again: (0, 0),
            part_sent: (0, 0),
            sent_other: (0, 0),
            queue_wait: (0, 0),
            rtt: (0, 0),
            heard: (0, 0, 0),
        });
        (lane, tx)
    }

    /// ⭐ MEASURED 2026-11-10 (launch_trade.py round 20, real nodes): the BTC pool's batch 1 expired while both custodians still
    /// ran (1,370 s and 2,476 s of its 2,700 s). This lane's message class carried 151 MB through one node's link for four
    /// runs whose engine payload is 22-45 MB: the re-send timer started when a message was QUEUED, so a deal-sized engine
    /// message waiting behind this node's own backlog was sent again before its first copy had left (each copy new bytes,
    /// relayed again by every node), and a node never recorded its own messages as seen, so each crossed the link three
    /// times. The timer runs from when a copy LEAVES this node (RFC 6298 §5.1), and a node never relays its own message back.
    #[test]
    fn a_lane_message_still_in_this_nodes_queue_is_never_sent_again_and_its_own_echo_is_never_relayed() {
        let k = [7u8; 32];
        let data = |out: &[DefiMpcMsg]| out.iter().filter(|m| matches!(m, DefiMpcMsg::Data { .. })).cloned().collect::<Vec<_>>();
        // CALIBRATION — the shape this lane had: a lane given no departure marks times a copy from its hand-off, so the same
        // message is sent again at the 5 s floor whatever this node's queue still holds, and its own echo is relayed as new
        let (mut old, old_tx) = running_lane(k);
        old_tx.send((1, vec![F255::ONE; 8_192])).expect("the engine's outbox"); // 8,192 elements ≈ 64 cells, a deal-sized message
        let first = data(&old.pump(0, 1_000));
        assert_eq!(first.len(), 1, "CALIBRATION: the engine's message goes out");
        let old_bytes = first[0].encode().expect("encodes");
        let old_again: usize = (1..=30u64).map(|s| data(&old.pump(0, 1_000 + s * 1_000)).len()).sum();
        assert!(old_again >= 1, "CALIBRATION: timed from its hand-off, the copy is sent again within 30 s");
        assert!(old.on_wire(&old_bytes), "CALIBRATION: a lane that never recorded its own message relays it back as new");

        // THE RUNTIME'S SHAPE: every copy's departure mark comes back, and this node's channel has not reached it
        let (mut lane, tx) = running_lane(k);
        tx.send((1, vec![F255::ONE; 8_192])).expect("the engine's outbox");
        lane.set_departed(0);
        let first = data(&lane.pump(0, 1_000));
        assert_eq!(first.len(), 1, "the engine's message goes out");
        let bytes = first[0].encode().expect("encodes");
        lane.queued(&first[0], &bytes, Some(270));
        assert!(!lane.on_wire(&bytes), "⛔ this node's own message, heard back from its peer, was relayed again");
        for s in 1..=300u64 {
            lane.set_departed(269);
            assert!(data(&lane.pump(0, 1_000 + s * 1_000)).is_empty(), "⛔ a message still in this node's own queue was sent again after {s} s");
        }
        // it leaves: the timer starts then, and a copy that left and was never acknowledged is still sent again
        lane.set_departed(270);
        assert!(data(&lane.pump(0, 302_000)).is_empty(), "the timer starts when the copy leaves");
        assert!(data(&lane.pump(0, 302_000 + HELLO_RESEND_MS - 1)).is_empty(), "no re-send before the wait");
        let again = data(&lane.pump(0, 302_000 + HELLO_RESEND_MS));
        assert_eq!(again.len(), 1, "⛔ a copy that left and was never acknowledged was not sent again");
        // the re-sent copy waits for its own departure too
        let b2 = again[0].encode().expect("encodes");
        lane.queued(&again[0], &b2, Some(600));
        for s in 1..=60u64 {
            lane.set_departed(599);
            assert!(data(&lane.pump(0, 302_000 + HELLO_RESEND_MS + s * 10_000)).is_empty(), "⛔ a re-sent copy still queued was sent a third time");
        }
        let r = lane.run.as_ref().expect("the run");
        assert_eq!((r.sent_first.0, r.sent_again.0), (1, 1), "the readout counts one first copy and one copy sent again");
        assert_eq!(r.queue_wait.1, 1, "the readout times the first copy's wait in this node's queue");
        // a copy the channel refused (its bound) counts as gone at once: the timer covers it as it covers a lost copy
        let (mut refused, rtx) = running_lane(k);
        rtx.send((1, vec![F255::ONE; 64])).expect("the engine's outbox");
        refused.set_departed(0);
        let m = data(&refused.pump(0, 1_000));
        refused.queued(&m[0], &m[0].encode().expect("encodes"), None);
        assert!(data(&refused.pump(0, 1_100)).is_empty(), "the refused copy's timer starts at the next look");
        assert_eq!(data(&refused.pump(0, 1_100 + HELLO_RESEND_MS)).len(), 1, "⛔ a copy the channel refused was never sent again");
    }
}

#[cfg(test)]
mod cover_window_tests {

// TWO-PARTY-REVIEWED: a pure function of one window's records (the cover leg a custodian proves, and the door's own verify over the
// values the door computes from the same records); the second party, a peer's door over its own ring, is the real-node check
// ui-live-native-swaps, where a batch's covers meet every custodian's door.
/// ⛔ DEFI-COVER-WINDOW (lane eco, 2026-12-08; docs/DEFI-COVER-WINDOW-DEEP-AUDIT-20261208.md) — A COVER IS MADE WHEN ITS CLOSED
/// EPOCH CARRIED NO OUTPUT, FROM THE OPEN EPOCH'S RECORDS AFTER ITS END, AS A FRESH REAL NOTE IS (B1b, the made tail). MEASURED (rigs
/// nsw25 and cs29, fd29 03210c26d): a real order's wrapper names the newest closed epoch's end (`CanonCarrier::spend_note`: `end` is
/// the carrier's last close, its note made in the open epoch after it); the batch's covers were proven over that closed epoch alone,
/// which on a rig is the fixture's idle epoch 0 with no output, so "the cover window carries no output to make a cover's note at"
/// ×1,814 and no batch was ever published (`ui-live-native-swaps` +22 on the board, `ui-live-coin-swaps`, `ui-live-pot-buy`,
/// `defi`). Asserted on a window of one empty closed epoch and two open records, the second carrying the only output: the cover leg
/// builds; its wrapper names the closed epoch's end and opens epoch 1; it states the made tail (`now` past `end`) and the root `R*`
/// the door computes over the same open records; and the door's own verify (`AbsenceGather::refusal`) holds it. CONTROL: the same
/// wrapper under another leaf commitment is refused. RED on fd29 (`car.spend(0, …)` took only a note held made in the closed epoch:
/// "the cover's absence wrapper did not prove over its window"), green after.
#[test]
fn defi_cover_a_cover_is_made_from_the_open_tail_when_its_closed_epoch_carried_no_output() {
    let span = crate::canon_carrier_core::EPOCH;
    let leaf: [u64; 8] = [101, 102, 103, 104, 105, 106, 107, 108];
    let mut recs: Vec<(Vec<[u8; 32]>, Vec<[u64; 8]>)> = vec![(Vec::new(), Vec::new()); span];
    recs.push((Vec::new(), Vec::new()));
    recs.push((Vec::new(), vec![leaf]));
    let w = crate::defi_lane::CanonCoverWindow { start_end: crate::canon_chain::genesis(), start_index: 0, recs };
    assert_eq!(w.open_epoch(), 1, "⛔ a window of one closed epoch and two open records opens epoch 1");
    let nf: [u64; 8] = [21, 22, 23, 24, 25, 26, 27, 28];
    let word = usdm_decider::whir_rec_block::key_word_of(0x0123_4567);
    let (_, (tag, lc, held)) = crate::defi_lane::canon_cover_leg(&w, 0, nf, [3; 8], word)
        .expect("⛔ DEFI-COVER-WINDOW: no cover was made though the open records after the closed epoch carry an output");
    let ws: Vec<crate::nf_sparse::CanonAbsence> = postcard::from_bytes(&held).expect("the cover's wrapper decodes");
    let x = ws.first().expect("the cover's wrapper is one absence object");
    let mut closed = crate::canon_carrier_core::CanonCarrier::starting_at(crate::canon_chain::to_lanes(&crate::canon_chain::genesis()), 0);
    for (k, (t, l)) in w.recs[..span].iter().enumerate() {
        closed.absorb(k as u64, &crate::canon_chain::record(t, l, k as u64)).expect("the closed epoch absorbs");
    }
    assert_eq!(x.end, crate::canon_chain::of_lanes(&closed.end), "⛔ the cover's wrapper names another end than the closed epoch's close");
    assert_eq!(x.epoch, 1, "⛔ the cover's wrapper states another epoch than the one its end opens");
    assert_ne!(x.now, x.end, "⛔ a cover made in the open records states no made tail");
    let roots: Vec<usdm_agg::absence_ssa::Lanes> = w.recs[span..]
        .iter()
        .enumerate()
        .map(|(k, (t, l))| usdm_agg::span_chain::leaves_root(&crate::canon_chain::record(t, l, (span + k) as u64).leaves).expect("a record's leaf root"))
        .collect();
    let empty = crate::canon_carrier_core::WindowAnchor::default().w().expect("the empty window's root");
    let r_star = usdm_agg::span_chain::tail_root_star(&usdm_agg::span_chain::window_root(&roots).expect("the open window's root"), &empty);
    assert_eq!(x.r, crate::canon_chain::of_lanes(&r_star), "⛔ the cover states another root than the door computes over the same open records");
    let beta = crate::canon_chain::tag_bucket(&tag).expect("the cover's tag is in a bucket's form");
    let at = |leaf_commit: [u64; 8]| crate::canon_chain::AbsenceGather::Verify {
        leaf: crate::canon_chain::to_lanes(&leaf_commit),
        end: crate::canon_chain::to_lanes(&x.end),
        r: crate::canon_chain::to_lanes(&x.r),
        beta,
    };
    assert_eq!(at(lc).refusal(&x.proof), None, "⛔ the door's verify refuses the cover's own wrapper");
    assert!(at([9; 8]).refusal(&x.proof).is_some(), "⛔ CONTROL: the door's verify held the cover's wrapper under another leaf commitment");
}
}
