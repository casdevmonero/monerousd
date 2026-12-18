// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐ §22c — NATIVE SPEND EVIDENCE: every node verifies, itself, every spend a block states (audit F14, 2026-11-10).
//!
//! WHAT WAS MEASURED. A block's note, tag and member ledgers lay each spend's carrier from the carrier's BYTES: its
//! opened row, its round values, its challenges. Nothing in the block proof checks the carrier's own opening proof, so a
//! producer lays a "carrier" no wallet proved (a garbage commitment, zero rounds, one opened cell solved until the gate
//! reads zero) and the block verifies (`usdm-decider` pin
//! `settlement_delta::producer_forgery_tests::a_block_cannot_state_a_spend_whose_carrier_nobody_proved`, 2026-11-10 12:09).
//! Such a row can publish a note of any value (inflation) or any tag (a freeze). Checking every carrier's opening inside
//! the block proof costs about ten thousand Poseidon rows per carrier, up to 768 carriers a block: about 180 times
//! today's block proof. It is not buildable at block cadence.
//!
//! THE RULE, BORROWED. Bitcoin: a block is its header AND its transactions, and a node connects a block only after it
//! has validated every one of them (`ConnectBlock` / `CheckInputScripts`). Zcash: every full node verifies every
//! shielded proof. This chain already obeys it for every framed class (a credit, a bond, a fill is judged natively at
//! the block door by `chain_object::admissible`); the ordinary send was the one class judged by the aggregate alone.
//! Here the send joins them: the block's spend transactions ride beside it ([`crate::block::Block::tx_bodies`], the
//! gossip envelope), and a row that states a spend is admitted only when one of those transactions, verified HERE,
//! states exactly that row.
//!
//! WHAT IS EVIDENCE. [`spend_evidence_of`] runs the three proofs a send carries, on the transaction's own fields and
//! nothing of this node's state: the spend carrier (value, both outputs, the nullifier, the claim tag, the filing digest,
//! the clock), the member leg (the input is a leaf under the anchor the transaction names, cross-bound to this spend)
//! and the cover arm (every carried tag is a real nullifier of the spender's or a derived decoy). The anchor's place in
//! the chain's ring is a fact about the chain and is judged at the fold (`Node::member_anchors_at_fold`), where every
//! node holds the same ring.
//!
//! WHAT A ROW IS. A ledger block's rows hide which are spends. A node that holds the body and its cover key recomputes
//! the block's cover cells (`note_transition::ledger_cover_cells`) and its carried objects' cells; a row with a cell in
//! neither set states a spend. A spend's HEAD row (its two real outputs, its nullifier, its claim tag) must be one
//! evidenced transaction's exact tuple, filing digest and a clock at or before the ledger's; every other spend-stated
//! tag must belong to a transaction whose head row this same block states. So no output is credited without its
//! nullifier, no nullifier is burned without its outputs, and nothing rests on a label the producer chose.
//!
//! §9.6 (this narrows the block door `Node::preverify_block`; it admits nothing that door refused):
//! 1 PoW: unchanged, verified before this runs. 2 Proof: the three carriers of every stated spend, verified natively on
//! a miss; a hit is a prior TRUE verdict for byte-identical transaction bytes. 3 Value: a note cell is credited only as
//! a cover cell (no opening exists), an object's cell (judged by the object's own rule) or an output of an evidenced,
//! conserving spend whose nullifier the same row burns. 4 Replay: unchanged, the spent set. 5 Bounded work: at most
//! `BLOCK_FIXED_TX_COUNT` bodies a block (the envelope keeps only named ids), three constant-size verifies each on a
//! miss, one BLAKE3 pass each on a hit; the cache holds at most [`CAPACITY`] entries. 6 Parity with the tx door
//! (`Node::send_verdict` + `member_carrier_verdict`): its spend arm, member leg and cover arm are this function's three
//! verifies with the same inputs; its state checks (anchor in this node's ring NOW, clock reached NOW, the pool's own
//! rules) are not evidence about the transaction and are judged by the fold in the block's canonical place.
//!
//! JOINERS. A node that adopts a bundle did not see the adopted blocks' transactions; its state's validity rests on the
//! work above it (docs/JOIN-BY-WORK-SPEC-20261106.md states that limit). Every block it then receives live passes here.
//!
//! O1-FOOTPRINT-REVIEWED: the cache holds at most [`CAPACITY`] evidences of about 1.3 KB each (≈ 5.3 MiB), FIFO-evicted,
//! never a function of height. An evicted entry costs its next presentation three verifies.
//! cons: three native verifies per stated spend per node on first sight (the gossip tx door records what it already
//! verified, so a pooled spend costs none again); about 0.5 MB per stated spend per block hop on the envelope.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};

use crate::block::Block;
use crate::hash::Hash32;
use crate::mempool::PqTx;
use crate::note_transition::SpendTuple;
use crate::spend_frontier::Digest4;

/// What one transaction's own proofs establish, read from the transaction alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendEvidence {
    pub tx_id: Hash32,
    /// The spend's head row: both outputs, the nullifier, the membership leaf commitment and the claim tag.
    pub tuple: SpendTuple,
    /// The filing digest its spend carrier binds last (DB-351).
    pub filing_d: Digest4,
    /// The chain clock its spend carrier was proven under (`PqTx::clock_ms`).
    pub clock_ms: u64,
    /// The spend-tree root its member leg proves the input under. Whether the chain's ring holds it is the fold's verdict.
    pub anchor: Digest4,
    /// Its whole constant-width tag set, in carried order (row 0 the nullifier, row 1 the claim tag).
    pub tags: Vec<[u8; 32]>,
}

/// How many evidences the cache holds.
pub const CAPACITY: usize = 4096;
const KEY_DOMAIN: &[u8] = b"monerousd/spend-evidence/v1";

struct Cache {
    held: HashMap<[u8; 32], Arc<SpendEvidence>>,
    order: VecDeque<[u8; 32]>,
}

fn cache() -> &'static Mutex<Cache> {
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Cache { held: HashMap::new(), order: VecDeque::new() }))
}

/// The cache key of an encoded transaction: every byte of it, so two bodies that differ anywhere are two questions.
fn body_key(body: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(KEY_DOMAIN);
    h.update(&(body.len() as u64).to_le_bytes());
    h.update(body);
    *h.finalize().as_bytes()
}

fn remember(key: [u8; 32], e: Arc<SpendEvidence>) {
    let Ok(mut c) = cache().lock() else { return };
    if c.held.insert(key, e).is_none() {
        c.order.push_back(key);
        while c.order.len() > CAPACITY {
            if let Some(old) = c.order.pop_front() {
                c.held.remove(&old);
            }
        }
    }
}

/// The fields of a send's evidence, read off the transaction with NO proof run: `None` for anything that is not a
/// two-output USDm send in its one encoding. Private: only [`spend_evidence_of`] (which then runs the proofs) and
/// [`record_verified_by_the_tx_door`] (whose caller ran them) build an evidence from it.
fn evidence_fields(tx: &PqTx) -> Option<SpendEvidence> {
    const PQ: usize = crate::cover::PQ_NOTE_BYTES;
    if tx.id != PqTx::content_id(&tx.blob) || crate::chain_object::unframe(&tx.blob).is_some() {
        return None; // a framed object is judged by its class rule at the block door, never as a send
    }
    if !tx.stake_notes.is_empty() || !tx.bond_notes.is_empty() {
        return None;
    }
    let _ = PQ;
    // ⭐⭐ PRIV-1: the width the switch names (2 under the constant chain: the spend's own two tags)
    if tx.output_units().is_none_or(|u| u.len() != 2) || tx.nullifiers.len() != crate::cover::tx_tag_width() {
        return None;
    }
    // ⭐⭐ PRIV-1, one encoding: under the constant chain a send has an empty spend-or-decoy field (its two tags are the spend
    // proof's publics), so a send that fills it is not of this form
    // O1-INFINITY-REVIEWED: a pure refusal over one tx's own fields; nothing is written, held or keyed.
    if crate::canon_chain::canon_live() && !tx.spend_or_decoy.is_empty() {
        return None;
    }
    let tuple = crate::node::Node::spend_tuple_of(tx)?;
    if tuple.tag1.iter().all(|b| *b == 0) {
        return None; // an all-zero row states no claim
    }
    let filing_d = crate::node::Node::tx_filing_d(tx)?;
    crate::note_transition::clock_hours(tx.clock_ms)?;
    // ⭐ A-F114 (B′): under the constant chain the spend carries NO member leg (its wrapper is its membership, judged by
    // `Node::member_carrier_verdict` and the fold's `canon_tag_spent`); the evidence names no anchor (a zero sentinel the
    // fold's anchor judge skips for this form, `Node::member_anchors_at_fold`)
    let member = if crate::canon_chain::canon_live() {
        if !tx.member_tuple.is_empty() || !tx.member_carrier.is_empty() {
            return None; // one encoding: a member leg beside the wrapper is not a send of this form
        }
        usdm_decider::member_path_gate::MemberTuple { leaf_commit: [0; 8], binder: [0; 8], anchor: [0; 8], outs: [0; 8] }
    } else {
        let m = crate::member_transition::read_tuple(&tx.member_tuple)?;
        if !crate::member_transition::cross_binds(&m, &tuple) {
            return None; // a member leg that speaks for another spend
        }
        m
    };
    if !tx.nullifiers.iter().all(|t| crate::spend_frontier::cm_bytes_to_root(t.as_bytes()).is_some()) {
        return None;
    }
    Some(SpendEvidence {
        tx_id: tx.id,
        tuple,
        filing_d,
        clock_ms: tx.clock_ms,
        anchor: member.anchor,
        tags: tx.nullifiers.iter().map(|t| *t.as_bytes()).collect(),
    })
}

/// THE EVIDENCE OF ONE SEND, from the transaction alone: its fields, then its three proofs. Pure; reads no node state.
/// A body in tree form is refused here (it carries no carrier; its statement is TRUE only beside the root its block
/// door verified): see [`tree_evidence_of`].
#[must_use]
pub fn spend_evidence_of(tx: &PqTx) -> Option<SpendEvidence> {
    if is_tree_form(tx) {
        return None;
    }
    proofs_evidence(tx)
}

/// ⭐ MILESTONE 2 (`crate::agg_root`) — is this a body in TREE form? It carries NO carrier: its spend carrier is the
/// tree tag and the commitment of its own statement (36 bytes, [`tree_statement_commit`]), its member and cover carriers
/// are empty. Everything a peer needs to state it is in the fields a full send carries beside its carriers.
#[must_use]
pub fn is_tree_form(tx: &PqTx) -> bool {
    tx.blob.len() == 36 && tx.blob[..4] == crate::agg_root::TREE_TAG
}

/// The 32 bytes a tree-form body's blob ends with: a commitment to every field its statement is read from, so the id
/// (`PqTx::content_id(blob)`) names ONE payment. It binds nothing a proof relies on (the root proves the statement the
/// peer derives from the fields themselves); it keeps two payments from sharing an id.
#[must_use]
pub fn tree_statement_commit(tx: &PqTx) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("MUSD/tree-form-statement/v1");
    // ⭐ D6′: and its pair outputs (`PqTx::pair_notes`), so two payments differing only there never share an id
    for part in [&tx.output_notes[..], &tx.member_tuple[..], &tx.membership_leaf_commit[..], &tx.pair_notes[..]] {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    }
    h.update(&(tx.nullifiers.len() as u64).to_le_bytes());
    for t in &tx.nullifiers {
        h.update(t.as_bytes());
    }
    h.update(&tx.clock_ms.to_le_bytes());
    let clues = postcard::to_allocvec(&tx.note_clues).unwrap_or_default();
    h.update(&(clues.len() as u64).to_le_bytes());
    h.update(&clues);
    // ⭐ A-F114 (B′): under the constant chain the wrapper's END is statement data (the canon leaf's `c_end`), so the id
    // names one payment at one end; the wrapper's bytes are the leaf's carrier and never travel in tree form
    if crate::canon_chain::canon_live() {
        let ends: Vec<crate::spend_frontier::Digest4> =
            tx.nullifier_absence.first().map(crate::nf_sparse::canon_wrappers).unwrap_or_default().iter().map(|w| w.end).collect();
        h.update(&(ends.len() as u64).to_le_bytes());
        for e in &ends {
            h.update(&crate::canon_chain::digest_bytes(e));
        }
        // ⛔ A-F173: and each wrapper's window block (`canon_tree_strip` now carries it), so the id names one window too
        for w in tx.nullifier_absence.first().map(crate::nf_sparse::canon_wrappers).unwrap_or_default() {
            h.update(&w.window_of);
        }
    }
    *h.finalize().as_bytes()
}

/// ⭐ A-F114 (B′) — a tree-form body's absence witnesses: each wrapper's END kept, its proof bytes dropped (the wrapper is
/// the canon leaf's middle carrier, verified in circuit by the holder; a peer needs only the end its statement names).
/// ⛔⛔ A-F173 (lane o1, 2026-11-30) — THE WINDOW BLOCK TRAVELS WITH THE TREE FORM. A spend's stated root is `R* = comp(R, W(X0))`
/// over its window block `X0` (`window_of`, CERT-SETTLE-CARRY T3), and every node that judges the tree form rebuilds `W` from
/// `window_of` (`canon_chain::open_window` → `spend_window_root`: at the fold, and at a bundle member's admission). This strip kept
/// end, now, R and the epoch but wrote `window_of: [0; 32]` (the field was added by 7d62545dd and this initializer was given a zero),
/// so every node rebuilt the EMPTY window's `W` for a spend proven against its wallet's X0, and every tree-form payment lost at its
/// fold with its outputs revoked. MEASURED (Solstice real nodes): run 6 (c15a625b) held 8 payments for aggregation and each node
/// revoked 8 (`[respend] ⛔ DB-358`), change's payment to change_b among them; run 7 (37d004a6) the first loss and every later one
/// "the spend's window root is not this node's for its records"; run 8 (b8c93554) the census at each loss "window blocks none (an
/// empty window) … the stated root equals the optimistic one: false, the applied one: false"; node 1 refused peer bundle members
/// 43 times in run 6 on the same string. The wallet always states its served X0 (`canon_carrier.rs` `window_of: anchor.x0`).
/// The window block is also bound into the tree form's id (`tree_statement_commit`), so two forms differing only in it never share one.
/// AI RESISTANT: (a) — the root the block proves fixes `R*`; a relayer or producer that changes `window_of` makes `W` and so `R*`
/// unequal and the payment's fold refuse it, as a changed end does; nothing is accepted that the wallet did not prove.
fn canon_tree_strip(ws: &[crate::nf_sparse::NfAbsenceWitness]) -> Vec<crate::nf_sparse::NfAbsenceWitness> {
    ws.iter()
        .map(|w| {
            let ends: Vec<crate::nf_sparse::CanonAbsence> = crate::nf_sparse::canon_wrappers(w)
                .into_iter()
                .map(|c| crate::nf_sparse::CanonAbsence { proof: Vec::new(), end: c.end, now: c.now, r: c.r, epoch: c.epoch, window_of: c.window_of, lc: c.lc })
                .collect();
            crate::nf_sparse::NfAbsenceWitness { proof: stripped_absence_bytes(&ends).unwrap_or_default(), ..w.clone() }
        })
        .collect()
}

/// ⛔⛔ PRIV-L2 STRIPPED-FIXED-LEN (lane o1, 2026-12-01; docs/UX-A-PLUS-DEEP-AUDIT-20261201.md "run 14 privacy") — the bytes a tree-form
/// body carries for its stripped wrapper statements, ONE length for every body: `postcard(ends)` zero-filled to `1 + n ×`
/// [`STRIPPED_STATEMENT_BYTES`]. postcard writes each digest lane and the epoch as a VARINT, so the natural encoding's length followed
/// the values (4 or 5 bytes a lane). MEASURED why (Solstice run 14, e512dc55, `uniform-shape` FAIL): 3,686 send bodies on both nodes
/// read in 5 shapes, their `absence` field 186-189 bytes. Every reader decodes with `postcard::from_bytes`, which reads the statements
/// and ignores the trailing fill, so no reader changes. SOUND: the fill is a deterministic function of the statements (every node's
/// `tree_form_of` makes the same bytes; the bundle relay compares bytes, `taken_member_statement`). FORMAT (Solstice): tree-form bytes.
/// `None` when the natural encoding is longer than the constant: one statement of canonical lanes (each < p < 2^32, a varint of at
/// most 5 bytes) is at most 1 + 3 × 8 × 5 + 10 + 32 = 163 bytes; a non-canonical lane past that leaves the tree form with no statement,
/// refused at its door (fail closed on that item). SCALE: 192 bytes a statement, ~30 more than the natural encoding (~1 KB a 32-slot
/// block). AI RESISTANT (b): a length no reader interprets.
/// ⭐⭐ SAT-PRIV step 4 (lane o1, 2026-12-02): a statement now also states its leg's leaf commit (`CanonAbsence::lc`, 8 lanes), so its
/// worst case is 1 + 3 × 8 × 5 + 10 + 32 + 8 × 5 = 203 bytes; the constant is 208. MEASURED why: at 192 every statement whose lanes
/// needed 5-byte varints (a random field element nearly always does) did not fit, `stripped_absence_bytes` answered `None`, and with
/// it every pad (`pad::pad_tx`) and tree form: no test node produced even an empty block (ntest52 on 21ae1d3ed: 9 agg-tree pins red at
/// "A produces", the pad pin at "a pad") — on real nodes every padded template would have failed. SCALE: 208 bytes a statement, two a
/// payment (its legs A and B): 417 bytes of absence field a body, ~13 KB a 32-slot block.
pub const STRIPPED_STATEMENT_BYTES: usize = 208;
#[must_use]
pub fn stripped_absence_bytes(ends: &[crate::nf_sparse::CanonAbsence]) -> Option<Vec<u8>> {
    let mut b = postcard::to_allocvec(ends).ok()?;
    let want = 1 + ends.len() * STRIPPED_STATEMENT_BYTES;
    if b.len() > want {
        return None;
    }
    b.resize(want, 0);
    Some(b)
}

/// The statement of a send, as the tree takes it (`agg_root::PaymentStatement`): the arguments of the three carrier
/// checks [`proofs_evidence`] makes, derived from the same fields the same way. `None` for anything that is not a
/// two-output USDm send in its one encoding.
fn statement_of(tx: &PqTx, e: &SpendEvidence) -> Option<crate::agg_root::PaymentStatement> {
    let root = crate::spend_frontier::cm_bytes_to_root;
    Some(crate::agg_root::PaymentStatement {
        c0: root(&e.tuple.out0_cm)?,
        c1: root(&e.tuple.out1_cm)?,
        nf: root(&e.tuple.nullifier)?,
        lc: root(&e.tuple.leaf_commit)?,
        d: e.filing_d,
        t1: root(&e.tuple.tag1)?,
        fee: usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC,
        hours: crate::note_transition::clock_hours(tx.clock_ms)?,
        member: if crate::canon_chain::canon_live() {
            usdm_decider::member_path_gate::MemberTuple { leaf_commit: [0; 8], binder: [0; 8], anchor: [0; 8], outs: [0; 8] }
        } else {
            crate::member_transition::read_tuple(&tx.member_tuple)?
        },
        tags: tx.nullifiers.iter().map(|t| root(t.as_bytes())).collect::<Option<_>>()?,
        absence: if crate::canon_chain::canon_live() { Some(canon_absence_statement(tx)?.0) } else { None },
        epoch: e.tuple.tag_epoch,
        // ⭐⭐ SC9-FEE-COMMIT: the spend's fee commitment, from its own tuple (a canonical digest, or no statement)
        fee_cm: root(&e.tuple.fee_cm)?,
        // ⭐⭐ SAT-PRIV step 4: leg B's cross-bind (its wrapper's statement), the canon form only
        lc_b: if crate::canon_chain::canon_live() { Some(canon_absence_statement(tx)?.1) } else { None },
    })
}

/// ⭐ A-F114 (B′) — a send's wrapper statement as the tree's canon leaf takes it: `[nf tag lanes, binder = nf, lc, end]`
/// (`absence_u::verify_spend`'s `spend_io`, exactly what the node's own door states in `canon_absence_refusal`), from the
/// spend's own input (`canon_chain::canon_spend_input`) and its ONE wrapper's end. `None` without exactly one wrapper.
/// ⭐ B1b: the fifth part is the spend's STATED window root `R`; the pool door and the fold check it against the node's own
/// window (`Node::canon_absence_refusal`), so a root the chain did not make loses there.
fn canon_absence_statement(tx: &PqTx) -> Option<([crate::spend_frontier::Digest4; 3], crate::spend_frontier::Digest4)> {
    // ⭐ B4: `[lc, end, R]` (`absence_u::spend_io_b4`): the nullifier is in no statement
    // ⭐⭐ SAT-PRIV step 4: a payment carries TWO wrappers — leg A's, then leg B's (the fee stamp's or the dummy's) — over one end, one
    // window root and one epoch (one carrier, one epoch a payment), and its published lc is `P(lc_a, lc_b')`. Returns leg A's statement
    // and leg B's cross-bind. Anything else is no canon payment.
    // one reading of a payment's legs: `canon_chain::canon_payment_legs`
    let [(_, lc_a, a), (_, lc_b, _)] = crate::canon_chain::canon_payment_legs(tx)?;
    Some(([lc_a, a.end, a.r], lc_b))
}

/// ⭐ MILESTONE 2 — THE EVIDENCE OF ONE TREE-FORM SEND and the statement its block's root must prove. NO proof runs
/// here: every field check a full send meets does ([`evidence_fields`]), and the evidence is TRUE only once the block's
/// root verifies over this statement in its carried place ([`block_spends_are_evidenced`]), which is the only door that
/// admits a block carrying one. `None` for a body that is not tree form, whose blob is not its own statement's
/// commitment, or that carries a carrier after all.
/// ⛔ PADS-PRODUCE-JOB diagnosis (lane speed5-b4, 2026-11-27): the FIRST check [`tree_evidence_of`] refuses `tx` on, as a fixed
/// string, or `None` when it is accepted. MEASURED why: on the m23 rig every padded block's tie exited before `prove_tie` with no
/// line ("the payments root did not prove", 7 blocks then never again), and this door is the tie's first silent exit for a pad.
/// DIGITAL-CASH-PRIVACY-REVIEWED: names a structural check only; no value, tag, amount or key.
#[must_use]
pub fn tree_evidence_refusal(tx: &PqTx) -> Option<&'static str> {
    if !is_tree_form(tx) {
        return Some("not tree form");
    }
    if tx.blob[4..] != tree_statement_commit(tx) {
        return Some("blob is not its statement's commitment");
    }
    if !tx.member_carrier.is_empty() || !tx.spend_or_decoy.is_empty() || !tx.membership_carrier.is_empty() {
        return Some("carries a carrier");
    }
    if crate::canon_chain::canon_live()
        && tx.nullifier_absence.first().map(crate::nf_sparse::canon_wrappers).unwrap_or_default().iter().any(|w| !w.proof.is_empty())
    {
        return Some("wrapper bytes beside the end");
    }
    if tx.id != PqTx::content_id(&tx.blob) {
        return Some("id is not its blob's");
    }
    if tx.output_units().is_none_or(|u| u.len() != 2) {
        return Some("not two output units");
    }
    if tx.nullifiers.len() != crate::cover::tx_tag_width() {
        return Some("tag count is not the width");
    }
    let Some(tuple) = crate::node::Node::spend_tuple_of(tx) else { return Some("no spend tuple") };
    if tuple.tag1.iter().all(|b| *b == 0) {
        return Some("zero claim tag");
    }
    if crate::node::Node::tx_filing_d(tx).is_none() {
        return Some("no filing digest");
    }
    if crate::note_transition::clock_hours(tx.clock_ms).is_none() {
        return Some("clock off the hour grid");
    }
    if !tx.member_tuple.is_empty() {
        return Some("a member tuple under the switch");
    }
    if !tx.nullifiers.iter().all(|t| crate::spend_frontier::cm_bytes_to_root(t.as_bytes()).is_some()) {
        return Some("a tag is not canonical");
    }
    let Some(e) = evidence_fields(tx) else { return Some("evidence fields (another check)") };
    if canon_absence_statement(tx).is_none() {
        return Some("no canon absence statement");
    }
    if statement_of(tx, &e).is_none() {
        return Some("no statement (a digest is not canonical)");
    }
    None
}

#[must_use]
pub fn tree_evidence_of(tx: &PqTx) -> Option<(SpendEvidence, crate::agg_root::PaymentStatement)> {
    if !is_tree_form(tx)
        || tx.blob[4..] != tree_statement_commit(tx)
        || !tx.member_carrier.is_empty()
        || !tx.spend_or_decoy.is_empty()
        || !tx.membership_carrier.is_empty()
        // ⭐ A-F114 (B′): a tree-form body carries its wrapper's END only; wrapper bytes beside it are a carrier after all
        || (crate::canon_chain::canon_live()
            && tx.nullifier_absence.first().map(crate::nf_sparse::canon_wrappers).unwrap_or_default().iter().any(|w| !w.proof.is_empty()))
    {
        return None;
    }
    let e = evidence_fields(tx)?;
    let st = statement_of(tx, &e)?;
    Some((e, st))
}

/// ⭐ MILESTONE 2 — THE HOLDER'S CONVERSION: verify a FULL send exactly as [`spend_evidence_of`] does and return its
/// tree form (no carrier; the stamp re-ground for the new id) with the statement its leaf proves. `None` unless the
/// full send verifies. The holder keeps the full send: its leaf and its block's ledger are laid from the full carriers.
#[must_use]
pub fn tree_form_of(tx: &PqTx, stamp_bits: u32) -> Option<(PqTx, crate::agg_root::PaymentStatement)> {
    if is_tree_form(tx) || !tx.membership_carrier.is_empty() {
        return None;
    }
    let e = spend_evidence_of(tx)?;
    let st = statement_of(tx, &e)?;
    let mut tree = tx.clone();
    tree.member_carrier = Vec::new();
    tree.spend_or_decoy = Vec::new();
    if crate::canon_chain::canon_live() {
        tree.nullifier_absence = canon_tree_strip(&tx.nullifier_absence);
    }
    tree.blob = crate::agg_root::TREE_TAG.to_vec();
    tree.blob.extend_from_slice(&tree_statement_commit(&tree));
    tree.id = PqTx::content_id(&tree.blob);
    // Real and padding transactions search from the same three-byte varint floor.
    tree.pow_stamp = tree.first_stamp_from(crate::pad::STAMP_BASE, stamp_bits)?;
    Some((tree, st))
}

/// ⭐ §14 THE BUNDLE RELAY — A PRODUCER'S CHECK OF ONE TAKEN MEMBER: does `tree` (the holder's tree-form body) state
/// exactly the payment `full` is, and does `full` verify? `full` must verify as [`spend_evidence_of`] requires (its three
/// carriers, which this producer's ledger will lay from), and `tree` must be byte for byte the tree form of `full` with the
/// holder's own stamp, which must meet `stamp_bits` here. Returns the statement the bundle's root must prove for it.
/// §9.6 (2) the carriers are verified here, by this node, never taken on the holder's word; (6) parity with
/// `Node::hold_for_aggregation`: the same verify and the same conversion, the stamp checked instead of ground.
#[must_use]
pub fn tree_form_matches(full: &PqTx, tree: &PqTx, stamp_bits: u32) -> Option<crate::agg_root::PaymentStatement> {
    if is_tree_form(full) || !full.membership_carrier.is_empty() || !is_tree_form(tree) {
        return None;
    }
    let e = spend_evidence_of(full)?;
    let st = statement_of(full, &e)?;
    let mut expected = full.clone();
    expected.member_carrier = Vec::new();
    expected.spend_or_decoy = Vec::new();
    if crate::canon_chain::canon_live() {
        expected.nullifier_absence = canon_tree_strip(&full.nullifier_absence);
    }
    expected.blob = crate::agg_root::TREE_TAG.to_vec();
    expected.blob.extend_from_slice(&tree_statement_commit(&expected));
    expected.id = PqTx::content_id(&expected.blob);
    expected.pow_stamp = tree.pow_stamp;
    if expected.stamp_work() < stamp_bits || postcard::to_allocvec(&expected).ok()? != postcard::to_allocvec(tree).ok()? {
        return None;
    }
    Some(st)
}

/// The three proofs of a send.
fn proofs_evidence(tx: &PqTx) -> Option<SpendEvidence> {
    let e = evidence_fields(tx)?;
    // 1. the spend carrier: value conserved into both recorded outputs, the nullifier, the leaf commitment, D, the claim
    //    tag and the clock: the statement the tx door verifies (`Node::send_verdict`'s spend arm)
    if !crate::note_transition::carrier_verifies_at(&tx.blob, &e.tuple, e.filing_d, tx.clock_ms) {
        return None;
    }
    // 2. the member leg: the input is a leaf under the anchor this transaction names, cross-bound above
    // ⭐ A-F114 (B′): under the constant chain, the spend's one absence wrapper instead (pure: the proof alone, at the
    // admitted shape, for the spend's own `(nf, lc)`; its END is judged against the window by the pool and the fold)
    if crate::canon_chain::canon_live() {
        // ⭐ B4: the wrapper states `(lc, end, R)`; the lane's tag is the spend carrier's (verified above at its stated epoch)
        // ⭐⭐ SAT-PRIV step 4: both legs' wrappers (`canon_payment_legs`: one end, one root, lc = P(lc_a, lc_b)), each under its own
        // cross-bind and the bucket the gate published (one key word a payment)
        let legs = crate::canon_chain::canon_payment_legs(tx)?;
        let cl = crate::canon_chain::to_lanes;
        let beta = crate::canon_chain::tag_bucket(&legs[0].0)?; // ⭐ B4 layer 7: the bucket the gate published
        for (_tag, leg_lc, w) in &legs {
            if !usdm_agg::absence_u::verify_spend(&w.proof, crate::canon_chain::SPEND_SHAPE, &cl(leg_lc), &cl(&w.end), &cl(&w.r), beta) {
                return None;
            }
        }
    } else {
        let member = crate::member_transition::read_tuple(&tx.member_tuple)?;
        if tx.member_carrier.is_empty() || !usdm_decider::member_path_gate::verify_member_path_carrier(&tx.member_carrier, &member) {
            return None;
        }
    }
    // ⭐⭐ PRIV-1: under the constant chain the two carried tags ARE the spend carrier's nullifier and claim publics (the tuple
    // reads rows 0 and 1, `Node::spend_tuple_of`), verified in step 1 at their stated epoch: no third proof states anything more
    if crate::canon_chain::canon_live() {
        return Some(e);
    }
    // 3. the cover arm: every carried tag is a real nullifier of the spender's or a correctly derived decoy
    let tags: Vec<Digest4> = tx.nullifiers.iter().map(|t| crate::spend_frontier::cm_bytes_to_root(t.as_bytes())).collect::<Option<_>>()?;
    if tx.spend_or_decoy.is_empty() || !usdm_decider::nf_sparse_air::verify_spend_or_decoy_bytes(&tx.spend_or_decoy, &tags) {
        return None;
    }
    Some(e)
}

/// The evidence of an ENCODED transaction (`postcard(PqTx)`, one of a block's carried bodies), verified once per node:
/// a hit returns the evidence a prior presentation of the byte-identical body established; a refused body is verified in
/// full every time it is presented (only a success is cached).
#[must_use]
pub fn evidence_of_body(body: &[u8]) -> Option<Arc<SpendEvidence>> {
    let key = body_key(body);
    if let Some(e) = cache().lock().ok().and_then(|c| c.held.get(&key).cloned()) {
        return Some(e);
    }
    let tx = crate::chain_object::decode_exact::<PqTx>(body)?;
    // lane agg: a tree-form body by its fields alone — its evidence is TRUE only beside the root its block door verified
    // (`block_spends_are_evidenced`), which is the only door that admits a block carrying one
    let e = Arc::new(if is_tree_form(&tx) { tree_evidence_of(&tx)?.0 } else { spend_evidence_of(&tx)? });
    remember(key, e.clone());
    Some(e)
}

/// The tx door's own verdict, recorded: called by `Node::admit_tx_shared` for a send whose spend arm, member leg and
/// cover arm that door has just verified (the gossip arm runs all three on the transaction). Nothing is verified here;
/// a caller that did not run the three proofs must not call this.
pub fn record_verified_by_the_tx_door(tx: &PqTx) {
    if is_tree_form(tx) {
        return; // a tree-form body's evidence is never a tx door's: it is judged with its block's root
    }
    let (Some(e), Ok(body)) = (evidence_fields(tx), postcard::to_allocvec(tx)) else { return };
    remember(body_key(&body), Arc::new(e));
}

/// Every evidenced send among a block's carried bodies, in carried order (a body that proves nothing contributes
/// nothing: the row it was meant for then has no evidence, and the door refuses the block).
#[must_use]
pub fn block_evidence(block: &Block) -> Vec<Arc<SpendEvidence>> {
    block.tx_bodies.iter().filter_map(|b| evidence_of_body(b)).collect()
}

/// Every cell a block's CARRIED OBJECTS justify on its ledger: each credit-set and bond-set object's carried note cms
/// and own nullifiers. The pure form of `Node::object_own_cells_of`, read under the block's own key (a block at the
/// door carries it); a set that does not open or fails the carriage rule contributes nothing (fail-closed).
#[must_use]
pub fn object_own_cells(block: &Block) -> HashSet<[u8; 32]> {
    let mut cells = HashSet::new();
    let mut take = |blob: &[u8]| {
        cells.extend(crate::chain_object::carriage_note_refs(blob).into_iter().flatten().map(|(cm, _)| cm));
        cells.extend(crate::chain_object::object_own_nullifiers(blob).into_iter().flatten());
    };
    if let Some(key) = crate::block::credit_seal_key(&block.header, block.cover_key.as_ref()) {
        if crate::consensus::credit_set_is_carried_with_its_subjects(block, Some(&key), false).is_ok() {
            for blob in crate::block::credit_set_iter(&block.credit_set, Some(&key), &block.wide_objects).into_iter().flatten() {
                take(&blob);
            }
        }
    }
    for tx in crate::node::Node::bond_set_entries(&block.bond_set).0.into_iter().flatten() {
        take(&tx.blob);
    }
    cells
}

/// One ledger row as the door reads it.
#[derive(Clone, Copy)]
pub struct Row {
    pub tuple: SpendTuple,
    pub filing_d: Digest4,
    /// The row's published JUSTIFIED flags, in cell order `out0, out1, tag0, tag1` (`slot_ledger::PUB_FLAGS` lanes
    /// `j0, j1, t0, t1`, nonzero = justified). A justified cell is not the ledger's to admit: the ledger door leaves it
    /// out of its allow-list (`note_transition::verify_ledger_on_wire_with`) and the object that justifies it admits it,
    /// or nothing does. So it states no spend and asks for no evidence here.
    pub justified: [bool; 4],
}

/// The rows of a published ledger list.
#[must_use]
pub fn ledger_rows(published: &[usdm_decider::settlement_delta::LedgerPublished]) -> Vec<Row> {
    use usdm_decider::slot_ledger::{PUB_D, PUB_FLAGS, PUB_LC, PUB_OUT0, PUB_OUT1, PUB_TAG0, PUB_TAG1};
    let b = crate::spend_frontier::leaf_to_cm_bytes;
    published
        .iter()
        .map(|p| Row {
            // ⭐ B4: a ledger row states no epoch; its tuple is read for its cells, never re-verified (`ledger_rows_as_spends`)
            tuple: SpendTuple { fee_cm: [0u8; 32], out0_cm: b(p[PUB_OUT0]), out1_cm: b(p[PUB_OUT1]), nullifier: b(p[PUB_TAG0]), leaf_commit: b(p[PUB_LC]), tag1: b(p[PUB_TAG1]), tag_epoch: 0 },
            filing_d: p[PUB_D],
            justified: core::array::from_fn(|k| p[PUB_FLAGS][k] != 0),
        })
        .collect()
}

/// The cells of `rows` that the LEDGER ITSELF admits and that are not the block's own cover or its objects': the cells
/// that state a spend. One predicate for the door and the fold. Returns, per row, which of `out0, out1, tag0, tag1` do.
#[must_use]
pub fn spend_stated_cells(r: &Row, decoys: &HashSet<[u8; 32]>, cover_notes: &HashSet<[u8; 32]>, objects: &HashSet<[u8; 32]>) -> [bool; 4] {
    let t = &r.tuple;
    let note = |c: &[u8; 32], j: bool| !(j || cover_notes.contains(c) || objects.contains(c));
    let tag = |c: &[u8; 32], j: bool| !(j || decoys.contains(c) || objects.contains(c));
    [note(&t.out0_cm, r.justified[0]), note(&t.out1_cm, r.justified[1]), tag(&t.nullifier, r.justified[2]), tag(&t.tag1, r.justified[3])]
}

/// THE ROW RULE. `decoys` / `cover_notes` are the block's own cover cells and `objects` its carried objects' cells; a
/// cell in neither is SPEND-STATED. Returns the evidence each spend head matched (in row order), or the reason a row
/// states a spend nothing here proves.
///
/// * a row with a spend-stated OUTPUT is a spend's head: one evidence's exact tuple (both outputs, nullifier, leaf
///   commitment, claim tag), its filing digest, and its clock at or before the ledger's;
/// * every other spend-stated TAG belongs to a transaction whose head row this block states (a spend's remaining
///   constant-width tags ride on rows whose outputs are cover).
/// "Spend-stated" is exactly "admitted by the ledger itself and not the block's own cover or its objects'"
/// ([`spend_stated_cells`]): the rule covers every cell the ledger door's allow-list would admit, and no other.
pub fn rows_evidenced<'a>(
    rows: &[Row],
    decoys: &HashSet<[u8; 32]>,
    cover_notes: &HashSet<[u8; 32]>,
    objects: &HashSet<[u8; 32]>,
    evidence: &'a [Arc<SpendEvidence>],
    ledger_clock_ms: u64,
) -> Result<Vec<&'a SpendEvidence>, &'static str> {
    let mut heads: Vec<&SpendEvidence> = Vec::new();
    let mut loose_tags: Vec<[u8; 32]> = Vec::new();
    for r in rows {
        let t = &r.tuple;
        let stated = spend_stated_cells(r, decoys, cover_notes, objects);
        if !stated[0] && !stated[1] {
            // no spend-stated output: its tags are cover, an object's, justified by another object, or a stated spend's tail
            loose_tags.extend([(t.nullifier, stated[2]), (t.tag1, stated[3])].into_iter().filter(|(_, s)| *s).map(|(c, _)| c));
            continue;
        }
        // a spend's head: every cell of it is the ledger's own (a head with a justified cell is no transaction's row)
        if r.justified.iter().any(|j| *j) {
            return Err("a row states a spend's output beside a cell another object justifies");
        }
        let Some(e) = evidence.iter().map(Arc::as_ref).find(|e| e.tuple.same_cells(t)) else { // ⛔ SOLSTICE M9: a row states no epoch
            return Err("a row states a spend no carried transaction proves");
        };
        if e.filing_d != r.filing_d {
            return Err("a spend row's filing digest is not its transaction's");
        }
        if e.clock_ms > ledger_clock_ms {
            return Err("a spend row's transaction was proven under a clock past the ledger's");
        }
        if heads.iter().any(|h| h.tx_id == e.tx_id) {
            return Err("one transaction stated as two spend rows");
        }
        heads.push(e);
    }
    let of_heads: HashSet<[u8; 32]> = heads.iter().flat_map(|e| e.tags.iter().copied()).collect();
    if loose_tags.iter().any(|c| !of_heads.contains(c)) {
        return Err("a tag no stated spend of this block carries");
    }
    // ⭐ THE OTHER DIRECTION (spec LEVEL-AGGREGATE §15.5, speed5 2026-11-16): every tag of every stated spend IS stated — its
    // head row's two and its tail rows' (`settlement_delta::plan_ledger_rows_with_tails` lays `tags[2p], tags[2p+1]` for
    // every p). Until now only the tag ledger's chain (in circuit) made a spend's tag set complete; read natively here it no
    // longer rests on that proof alone, which is what lets a block in tree form carry a ledger without the bound step. A row
    // plan that leaves one of a spend's tags out would let that tag (a real nullifier among the decoys) stay unspent: refused.
    // §9.6: (3) value — a spend's every nullifier enters the set; (5) work — one set over ≤ the block's tag cells.
    // AI RESISTANT: (b) code, over the carried transactions every node verified itself. cons: none for an honest block.
    let stated: HashSet<[u8; 32]> =
        heads.iter().flat_map(|e| [e.tuple.nullifier, e.tuple.tag1]).chain(loose_tags.iter().copied()).collect();
    if heads.iter().any(|e| e.tags.iter().any(|t| !stated.contains(t))) {
        return Err("a stated spend's tag no row of this block states");
    }
    Ok(heads)
}

/// THE BLOCK DOOR'S QUESTION (`Node::preverify_block`, after the block's own proofs verified): is every spend this
/// block states the statement of a transaction it carries and this node verified? A ledger block is judged with its body
/// and cover key in hand, as the envelope delivers them; one that arrives without them cannot be judged and is refused
/// as a copy (the block's id is not condemned: a whole copy is judged afresh).
pub fn block_spends_are_evidenced(block: &Block) -> Result<(), &'static str> {
    let Some(nt) = block.note_transition.as_ref() else {
        return Ok(()); // no transition: the graft admits no spend's notes or tags at all
    };
    // The carried transactions are the ones this block's id commits (`NoteTransition::bodies`): every node that holds
    // the block then holds the same transactions, so what each decides from them here and at the fold is one verdict.
    // ⭐ SC8 g3: one rule for a whole and a stripped body (`block::bodies_match_commit`: a wide block by its parts' commitments)
    if !crate::block::bodies_match_commit(block, &nt.bodies) {
        return Err("the transactions beside this copy are not the ones the block commits");
    }
    // ⭐ lane agg — THE TREE-FORM BODIES' ROOT (`crate::agg_root`): a tree-form body carries no carrier at all; the
    // block's ONE root must prove every such body's statement, in carried order, or no row of this block is evidenced.
    // A block that carries no tree-form body carries no root (one encoding of "this block aggregates"; a body in any
    // other form is a full body and meets the full verify).
    let mut statements = Vec::new();
    for body in &block.tx_bodies {
        let Some(tx) = crate::chain_object::decode_exact::<PqTx>(body) else { continue };
        if is_tree_form(&tx) {
            // a tree-form body whose fields state nothing is refused whole: a root cannot be judged over a hole
            let (_, st) = tree_evidence_of(&tx).ok_or("a tree-form transaction whose fields are not one statement")?;
            // ⭐ B4 — THE EPOCH JOIN in tree form: a payment's gate proved its tag for the block's ONE stated epoch (the epoch
            // the ledger's rows are held to and the fold joins to its wrapper), or no row of this block is evidenced
            if st.epoch != nt.tag_epoch {
                return Err("a tree-form transaction's tag is for another epoch than its block states");
            }
            statements.push(st);
        }
    }
    if statements.is_empty() {
        // ⭐ SOLSTICE V2-j (1): a block relayed without its payments' bodies (they ride to the span's custody committee and the
        // payee) names its ONE root in its header; the root is checked against that io alone (`verify_block_root_io`), and the
        // span proof binds every payment of it to that io in circuit — the statements this door would have read
        if crate::canon_chain::canon_live() && block.header.solstice_pay > 0 {
            let [root] = block.agg_tables.as_slice() else { return Err("a block naming payments carries other than one root") };
            let w = crate::node::objects::span_proof_tx::header_root_io(&block.header);
            let io: [usdm_decider::hiding_decider::Fa4; 8] = core::array::from_fn(|i| p3_field::PrimeCharacteristicRing::from_u32(w[i]));
            // ⭐ SC3p: by the header's part shape (D5's consecutive form when it states none)
            // ⭐⭐ SC9-PADS: a tied header's root is the tied kind (`node::root_is_tied`, the header's alone)
            let counts = crate::block::block_part_counts(&block.header);
            // ⭐⭐ OBJ-ROOM: the held count has its shape (a tied part 0's), and the tied kind is read at it
            if !crate::node::held_is_shaped(&block.header) {
                return Err("a block holds slots outside a tied part 0");
            }
            let ok = if crate::node::root_is_tied(&block.header) {
                let held = crate::block::tied_held(&block.header);
                usdm_agg::tree_ssa::verify_block_root_tied(&io, counts.len().max(1), block.header.solstice_ledger_bind as usize, held, root)
            } else {
                usdm_agg::tree_ssa::verify_block_root_io_parts(&io, &counts, block.header.solstice_ledger_bind as usize, root)
            };
            if !ok {
                return Err("the block's one root does not verify against the io its header names");
            }
            return Ok(());
        }
        if !block.agg_tables.is_empty() {
            return Err("a block with no tree-form transaction carries a root");
        }
    } else {
        // §14 THE BUNDLE RELAY: one root a bundle, the bundles' bodies contiguous in carried order, the roots in that order
        // (`agg_root::verify_roots`); one root is the case the one-root door was
        // ⭐ SOLSTICE V2-j (3): under the switch the ONE root is `block_tree(n)` (payments, then the ledger node)
        let ok = if crate::canon_chain::canon_live() {
            crate::node::solstice_root_proves(block, &statements)
        } else {
            crate::agg_root::verify_roots(&statements, &block.agg_tables)
        };
        if !ok {
            return Err("the block's roots do not prove its tree-form transactions' statements, run by run in carried order");
        }
    }
    // ⭐ SOLSTICE (ledger retirement, reader 4; the payload-slot law): under the switch nothing of consensus reads the ledger's
    // rows or the payload any more — the fold's items are the root-proven statements (`respend_items`), the anchors are the
    // root-proven wrappers (`native_spend_anchors_at_fold`), the fee count is the winning statements (`applied_spend_count_at_fold`),
    // the canonical record is the fold's (`fold_block_native`), and the ledger's own laws are proven inside the ONE root (its
    // ledger node). What this arm still checks — the ledger's cells against the payload's slots — is DELIVERY (which notes a
    // scanning wallet finds in the record), and a check that reads the payload would refuse on the nodes that hold it and pass
    // on those that do not: a fork. So under the switch it is no door. The payee's receipt (V6) carries what a payee needs; a
    // record that fails to deliver to a scanning wallet is the open feature `chain:delivery-fraud-proof` (its custodians'
    // bad-encoding fraud proof, BORROWED: Celestia), which is no door of this arm.
    if crate::canon_chain::canon_live() {
        return Ok(());
    }
    let evidence = block_evidence(block);
    if Some(nt.shape) != crate::note_transition::ledger_shape_wire() {
        // the legacy list: one tuple per stated spend, nothing hidden
        let spends = crate::note_transition::spend_tuples(nt).ok_or("a transition whose tuple list does not decode")?;
        return spends
            .iter()
            .all(|s| evidence.iter().any(|e| e.tuple == *s))
            .then_some(())
            .ok_or("a stated spend no carried transaction proves");
    }
    let published = crate::note_transition::decode_ledger_published(&nt.tuples).ok_or("a ledger whose list does not decode")?;
    let key = block.cover_key.ok_or("a ledger block without its cover key cannot be judged")?;
    if block.output_notes.is_empty() {
        return Err("a ledger block without its body cannot be judged");
    }
    let slots = crate::note_transition::header_note_cms_of_bodies(&block.output_notes, &key).ok_or("a body no slots derive from")?;
    if !crate::note_transition::ledger_outs_are_the_header_slots(&published, &slots) {
        return Err("the ledger's note cells are not the slots this body and key derive");
    }
    let (decoys, cover_notes) = crate::note_transition::ledger_cover_cells(&block.output_notes, &key);
    let objects = object_own_cells(block);
    rows_evidenced(&ledger_rows(&published), &decoys, &cover_notes, &objects, &evidence, nt.clock_ms).map(|_| ())
}

/// The anchors a held block's stated spends were proven under, by the head row each belongs to: what the fold judges
/// against the chain's ring. `None` when the block's rows are not evidenced here (a block that entered by a by-work door
/// and carries no bodies): the fold then has no native anchor to judge and says so.
#[must_use]
pub fn stated_spend_anchors(
    block: &Block,
    rows: &[Row],
    decoys: &HashSet<[u8; 32]>,
    cover_notes: &HashSet<[u8; 32]>,
    objects: &HashSet<[u8; 32]>,
    ledger_clock_ms: u64,
) -> Option<Vec<(SpendTuple, Digest4, Vec<[u8; 32]>)>> {
    let evidence = block_evidence(block);
    let heads = rows_evidenced(rows, decoys, cover_notes, objects, &evidence, ledger_clock_ms).ok()?;
    Some(heads.into_iter().map(|e| (e.tuple, e.anchor, e.tags.clone())).collect())
}

#[cfg(test)]
mod af173_tests {
    /// ⛔ A-F173 — the tree form keeps its spend's window block and the id commits to it. RED before the fix: `canon_tree_strip`
    /// wrote `window_of: [0; 32]` (MEASURED on real nodes, Solstice runs 6-8: every tree-form payment lost at its fold on "the spend's
    /// window root is not this node's for its records", the census reading an empty window); GREEN after: the window block survives.
    #[test]
    fn af173_the_tree_form_keeps_its_spends_window_block_and_its_id_names_it() {
        let wrapper = |x0: [u8; 32]| crate::nf_sparse::CanonAbsence { proof: vec![1, 2, 3], window_of: x0, ..Default::default() };
        let witness = |x0: [u8; 32]| crate::nf_sparse::NfAbsenceWitness { proof: postcard::to_allocvec(&vec![wrapper(x0)]).expect("encodes"), ..Default::default() };
        let stripped = super::canon_tree_strip(&[witness([7u8; 32])]);
        let ws = crate::nf_sparse::canon_wrappers(&stripped[0]);
        assert_eq!(ws.len(), 1, "one wrapper in, one out");
        assert_eq!(ws[0].window_of, [7u8; 32], "⛔ A-F173: the tree form dropped its spend's window block");
        assert!(ws[0].proof.is_empty(), "the wrapper's proof bytes still leave the tree form");
        // CALIBRATION: two tree forms that differ only in the window block do not share an id
        let tx = |x0: [u8; 32]| crate::mempool::PqTx {
            fee_cm: [0u8; 32],
            clock_ms: 0,
            note_clues: Vec::new(),
            account_targets: Vec::new(),
            id: crate::hash::Hash32([0u8; 32]),
            blob: Vec::new(),
            weight: 1,
            nullifiers: Vec::new(),
            pow_stamp: 0,
            output_notes: Vec::new(),
            stake_notes: Vec::new(),
            bond_notes: Vec::new(),
            nullifier_witnesses: Vec::new(),
            nullifier_absence: super::canon_tree_strip(&[witness(x0)]),
            membership_carrier: Vec::new(),
            membership_leaf_commit: [0u8; 32],
            membership_tip: Vec::new(),
            membership_folded_through: 0,
            spend_or_decoy: Vec::new(),
            member_carrier: Vec::new(),
            member_tuple: Vec::new(),
            pair_notes: Vec::new(),
        };
        if crate::canon_chain::canon_live() {
            assert_ne!(super::tree_statement_commit(&tx([7u8; 32])), super::tree_statement_commit(&tx([9u8; 32])), "⛔ the id does not name the window block");
        }
    }
}
