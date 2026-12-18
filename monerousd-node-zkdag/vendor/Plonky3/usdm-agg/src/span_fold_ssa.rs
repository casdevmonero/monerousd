// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol. It is NOT part of the Monero Project. Licensed under the Apache
// License, Version 2.0; see the LICENSE and NOTICE files at the repository root.
//! ⭐ SOLSTICE V1-b — THE SPAN FOLD PROOF: the state transition of sixteen blocks, proven (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md
//! §5 V1-b). BORROWED: Mina's blockchain SNARK (a node checks the transition, never re-executes it), Aztec's nullifier tree.
//!
//! The fold every node runs today (`respend.rs:240 decide_at_fold`): items in canonical order; an item LOSES when one of its
//! tags is already spent (an earlier winner of the epoch, this block's included); a winner's tags are admitted, its outputs
//! credited; a loser admits nothing. This program proves exactly that over one whole aligned span of [`SPAN_FIXED_RECORDS`]
//! blocks (Solstice: one block = one record), so a node holds `(C, I, n)` — the chain end, the epoch tree's root and count — and
//! checks one proof a span:
//! * a block is [`EV`] EVENT slots in canonical item order, each item its tags then its outputs. Per slot: `e` (used, the used
//!   slots first), `k` (a tag, else an output), `s` (same item as the slot before), and the fold's own `w` (the item won) and
//!   `c` (this tag is the loser's conflict). Constraints: booleans; `e` monotone; `s ⇒ e`; `s ⇒ w = w_prev`; inside an item no
//!   tag follows an output; `c ⇒ e·k·(1 − w)`; at each item's last slot the item's `c` count is `1 − w` (a loser names ONE
//!   conflict, a winner none);
//! * per slot, an INSERTION into the epoch tree of `a ? t : filler` (`a = e·k·w`, an admitted tag) and a MEMBERSHIP of
//!   `c ? t : low sentinel`, both against the tree AS IT STANDS at that slot; the tree steps only on `a` (selected per lane). So a
//!   winner's tag is absent from every earlier winner of the epoch, and a loser's conflict is a member of it — FIRST WINS, and
//!   no prover can drop an honest item (its loss needs a member) or admit a double spend (its insert needs an absence);
//! * the record of each block: `T = sponge(dom ‖ (a ? t : 0) a slot)`, `L` = the tree over `(e·(1 − k)·w ? t : 0)` a slot
//!   (a winner's output at its event position), `S` = the span's sorted root over every admitted tag (V1-a's order and
//!   permutation: an admitted slot is the factor `ρ − f(t)`, any other slot 1; a sorted padding leaf (flag `h`, monotone, forced
//!   to the high sentinel) 1);
//! * the chain: sixteen record steps and the span step, and the statement
//!   `sponge(C_start ‖ C_end ‖ I_before ‖ n_before ‖ I_after ‖ n_after ‖ D_1..D_16 ‖ span_aux ‖ end_aux…)`, `D_r` =
//!   the block ROOT's io ([`block_root_io`], recomputed here from its payments' leaf preimages, each item read out of them),
//!   what block `r`'s header commits (V2), so an item admitted is a payment the block's root proved and no other.
//! SOUND: every walk is checked against a root the state names; order is strict on range-checked limbs; the permutation's
//! challenges are drawn after `C_start`, every `T`, every `D` and `S` are absorbed (Schwartz–Zippel, ≤ 2·8,192 / |Ea4|).
//! A block whose item repeats a tag inside itself has no proof (its second insert has no absence); the block door refuses it
//! (V2's row), never the chain.
//! SCALE: a constant per span — 8,192 event slots, each one insertion (four walks of 18) and one membership; nothing grows with
//! height, nodes or the bonded set; the epoch tree resets at each epoch's first span.
//! AI RESISTANT: (a) — a proof every node checks; a lying prover meets a failed constraint or a Schwartz–Zippel bound.

use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use usdm_decider::hiding_decider::{Ea4, Fa4};

use crate::absence_ssa::{base, bit, end_aux, filler_tag, Lanes};
use crate::epoch_imt::{emit_insert, emit_member, imt_consts, EpochImt, InsertWitness, MemberWitness};
use crate::sorted_span::{high_sentinel, low_sentinel, SortedSpan, CAP, SPAN_TAGS_MAX};
use crate::span_build_ssa::{assert_le, compress, fingerprint, limbs};
use crate::span_chain::{leaves_root, record_step_of, span_aux, span_of, span_step_of, tags_digest, REC_LEAVES, SPAN_FIXED_RECORDS};
use crate::ssa::{Addr, Builder, Chal, Ext, RATE, ZERO};
use crate::tree_ssa::{sponge_addrs, sponge_words};

/// Event slots one block holds: its tag slots and its output slots, in item order (256 + 256).
pub const EV: usize = 512;
/// The depth of a record's leaf tree over its event positions: `2^EV_DEPTH = EV`.
pub const EV_DEPTH: usize = 9;
const _: () = assert!(1 << EV_DEPTH == EV);
/// The tags one block may admit (the sorted tree holds a span's 4,096).
pub const BLOCK_TAGS: usize = 256;
const _: () = assert!(SPAN_FIXED_RECORDS * BLOCK_TAGS == SPAN_TAGS_MAX);
/// `tags_digest`'s domain word (span_chain.rs).
const T_DOMAIN: u32 = 0x5441_4731;

/// One item of a block: its tags, then its outputs (each eight lanes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub tags: Vec<Lanes>,
    pub outputs: Vec<Lanes>,
}

/// One block as the fold reads it: its record index and its items in canonical order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockItems {
    pub index: u64,
    pub items: Vec<Item>,
    /// ⭐ V2-b — the block's [`PAY`] payments as their leaf preimages (`tree_ssa::leaf_preimage`): the block root's io is a
    /// function of exactly these ([`block_root_io`]), and each item is read out of them.
    pub payments: Vec<Vec<Fa4>>,
    /// ⭐ V2-g — the block's framed objects, in carried order, each one item: its own tags, then (⛔ A-F125) the leaves of the
    /// notes it credits, so a winning object's notes are record leaves like a winning payment's outputs.
    pub objects: Vec<Item>,
    /// ⭐ V2-j (3) — the block's ledger node io (`tree_ssa::ledger_io`): the block root is `block_tree(n)`, its last merge
    /// `[payments, ledger]`, so the root io is `sponge(payments io ‖ ledger io)`; the ledger io is bound only through the root
    /// io, which the root proves (the tree ledger proof verified in circuit).
    pub ledger_io: Lanes,
    /// ⭐ PROVER MARKET PIECE 3 (docs/PROVER-PAYOUT-DEEP-AUDIT-20261123.md D4) — the block root's merge provers' payout openings
    /// in level order (`tree_ssa::paid_merges`: one a payment), or empty (no payouts: every merge absorbs zero). A witness here,
    /// bound through the root io, which the block's root proves and its header names.
    pub payouts: Vec<Lanes>,
    /// ⭐ SOLSTICE V3 WIDTH D5 — this record is part `part.0` of `part.1` of its block ((0, 1): the whole block, today's record).
    /// For a part, `payouts` are its own subtree's (`tree_ssa::split_payouts`).
    pub part: (usize, usize),
    /// ⭐ D5 — the LAST part only: its siblings' subtree ios (parts 0 … k − 2, `part_io`) and the payouts above the parts (the
    /// ledger merge's last).
    pub siblings: Vec<Lanes>,
    pub upper: Vec<Lanes>,
    /// ⛔ A-F125 — the objects (indexes into `objects`) the FOLD REFUSED (their own door, at the block's fold step: `Node::
    /// object_refused`), each of which loses with no conflict: its tags admitted nowhere, its credited notes no leaf. BORROWED:
    /// Kaspa's acceptance data (a merged block's transactions judged at the merging fold, the accepted set committed). The span
    /// proof takes them as the prover's witness (`rf`), so a node that folds bodies holds the prover to its own verdict through
    /// `C`; a proof-only node trusts an object's validity to the body-folding nodes until V2-g2, as it already did.
    pub refused: Vec<usize>,
    /// ⛔⛔ A-F173-ONE-VERDICT (docs/SOLSTICE-RESTORE-DEEP-AUDIT-20261130.md) — the PAYMENTS (indexes into `items`) whose OWN door the
    /// fold step refused (the root-proven wrapper's window rules — a cross-epoch re-spend, a stale or forged end — or a block root that
    /// does not prove its statements: `Node::respend_decide_at_fold`, the tags recorded as `DagNode::pay_refused`). Each loses as a
    /// refused object does: its tags admitted nowhere, its outputs no leaf, `rf` in the span proof. BEFORE: no payment could be
    /// refused here, so a payment the node stripped from the row it serves stayed CREDITED in the record every spend proves against
    /// (MEASURED, Solstice runs 6-8: every tree-form payment revoked from the row while the record held its outputs). The node now
    /// strips the row of exactly this fold's losing payments, so the row and the record are one verdict. A refusal only removes a
    /// credit (`rf ⇒ ¬w`); held to the prover through `C` by every body-folding node, as an object's refusal is.
    pub refused_pay: Vec<usize>,
    /// ⭐⭐ FIN-FOLD-WINDOW (design §9.25, FIN-FOLD REFINED) — the tags a lock CERTIFICATE carried in this block's look-ahead window
    /// ((B − Δ, B + Δ] on the selected chain) binds to a payment that is NOT the one spending them here: a payment of this block
    /// whose tag is one of them LOSES, whatever its canonical position (a certified payment, final before its block, is never
    /// beaten by an uncertified double spend). Empty — today's first-wins exactly — until the producer fills it from the window.
    /// ⭐⭐ FIN-CERT-LIST: each entry is `(tag, the certified payment's first-output leaf)`; an item spending a listed tag loses unless
    /// its own first output IS that leaf (it is the certified payment). One list for the record, the same on every node.
    pub cert_list: Vec<(Lanes, Lanes)>,
    /// ⭐ SC8b — a lockstep part's recombination path (its block's sealed `part_paths`), carried by its span proof (`SpanProof::paths`)
    /// so its record is tied along it to the block's root io; `None` for every other record.
    pub path: Option<SpanPath>,
    /// ⭐⭐ SOLSTICE SC9-PADS — a TIED record (its part padded with pads and tied, `pad_tie`): the part's listed payout leaves (one a
    /// paid merge of a full part, level order: a share when live, a zero-value note otherwise — the tie set each) and the producer
    /// fee leaf last. Its io is the tie's (`pad_tie::tie_io` over `payments` and these leaves), its payouts are these
    /// leaves (each credited as given: no live rule — the tie already priced it), and the block's top is unpaid. `None`: the
    /// pre-pad form (raw payments, openings).
    pub tie: Option<TiedPart>,
}

/// ⭐⭐ SC9-PADS — what a tied record carries beside its slots' preimages: its listed leaves, the paid merges' payout leaves in level
/// order and the producer fee leaf last (`pad_tie::producer_fee_leaf`, SC9-PADS-FEES) — each credited as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TiedPart {
    pub leaves: Vec<Lanes>,
}

/// ⭐⭐ SOLSTICE SC9-PADS — every full part's record is TIED (`BlockItems::tie`): its slots are reals and pads, its io the tie's.
/// FORMAT (Solstice). A function of the record's payment count alone, so the prover's shell, the verifier's kinds and the fold
/// agree on the form with no bit a header must carry.
pub const PADS_TIED: bool = true;

/// Is a record of `n` payment slots a tied part ([`PADS_TIED`] and a full part's slots)?
#[must_use]
pub fn record_is_tied(n: usize) -> bool {
    PADS_TIED && n == crate::tree_ssa::PART_PAYMENTS
}

/// The number of leaves a tied record lists: one a paid merge of a full part's tree, then the producer fee leaf (SC9-PADS-FEES).
#[must_use]
pub fn tied_leaf_count() -> usize {
    crate::tree_ssa::tree_of(crate::tree_ssa::PART_PAYMENTS).map_or(0, |t| crate::tree_ssa::paid_merges(&t).len() + 1)
}

/// ⭐ D5 — a record's role in its block's statement: 0 the whole block (`Kind::BlockFold`), 1 a part below the last, k ≥ 2 the
/// last of k (`Kind::BlockPart`).
#[must_use]
pub fn part_role(part: (usize, usize)) -> usize {
    if part.1 <= 1 {
        0
    } else if part.0 + 1 < part.1 {
        1
    } else {
        part.1
    }
}

/// ⭐⭐ SC8b — the role bit of a lockstep LAST part that walks its own PATH (`path_shape(k − 1, k)`) instead of recombining its k − 1
/// siblings: `PATH_FORM | k`, a distinct program (`part_kind`), so a verifier and a prover agree on the form by the role alone.
pub const PATH_FORM: usize = 1 << 20;

/// ⭐ SC8b — a record's role with its form: `part_role`, with `PATH_FORM` set on a last part that carries its path.
#[must_use]
pub fn record_role(part: (usize, usize), has_path: bool) -> usize {
    let r = part_role(part);
    if r >= 2 && has_path { r | PATH_FORM } else { r }
}

/// ⭐ SC8b — the path-form last part's root io from its own subtree io: `path_shape(k − 1, k)`'s walk over `siblings` (one a full
/// step) and `upper` (one payout a full step, then the ledger merge's), then the ledger merge.
fn path_form_root(own: &Lanes, k: usize, siblings: &[Lanes], upper: &[Lanes], ledger_io: &Lanes) -> Option<Lanes> {
    let shape = path_shape(k - 1, k);
    let full = shape.iter().filter(|s| s.0).count();
    if siblings.len() != full || upper.len() != full + 1 {
        return None;
    }
    let mut it = siblings.iter().zip(upper);
    let zero = [Fa4::ZERO; RATE];
    let steps: Vec<PathStep> = shape
        .iter()
        .map(|&(f, right)| if f { it.next().map(|(sb, py)| PathStep { sibling: Some(*sb), right, payout: *py }) } else { Some(PathStep { sibling: None, right, payout: zero }) })
        .collect::<Option<_>>()?;
    Some(recombine_along(own, &steps, ledger_io, &upper[full]))
}

/// ⭐ D5 — the program kind of a record's fold.
#[must_use]
pub fn part_kind(n: usize, role: usize) -> crate::tree_ssa::Kind {
    if role == 0 {
        crate::tree_ssa::Kind::BlockFold(n)
    } else {
        crate::tree_ssa::Kind::BlockPart(n, role)
    }
}

/// ⭐ D5 — A RECORD'S ROOT SLOT natively (what its statement names): the whole block's root io (`block_root_io`), a part's
/// subtree io (`part_io`, lifted), or — the last part — the block's root io recombined from its siblings', its own, the ledger and
/// the payouts above (`recombine_io`): the header's.
#[must_use]
pub fn record_root_io(b: &BlockItems) -> Lanes {
    // ⭐⭐ SC9-PADS: a tied record's part io is its tie's; the top beside the ledger is unpaid (audit 'DECIDED (the top payout)')
    if let Some(t) = &b.tie {
        let own = crate::pad_tie::tie_io(&b.payments, &t.leaves);
        return match part_role(b.part) {
            0 => recombine_io(&[own], &b.ledger_io, &[]),
            1 => own,
            // every merge above a tied part is unpaid, the top too: the path's payouts are zeros, never the body's
            _ if b.path.is_some() => {
                let full = path_shape(b.part.1 - 1, b.part.1).iter().filter(|s| s.0).count();
                path_form_root(&own, b.part.1, &b.siblings, &vec![[Fa4::ZERO; RATE]; full + 1], &b.ledger_io).unwrap_or([Fa4::ZERO; RATE])
            }
            _ => {
                let mut ds = b.siblings.clone();
                ds.push(own);
                recombine_io(&ds, &b.ledger_io, &[])
            }
        };
    }
    match part_role(b.part) {
        0 => block_root_io(&b.payments, &b.ledger_io, &b.payouts),
        1 => part_io(&b.payments, &b.payouts, true),
        // ⭐ SC8b: a lockstep last part that carries its path walks it (its siblings and upper ARE its path)
        _ if b.path.is_some() => path_form_root(&part_io(&b.payments, &b.payouts, true), b.part.1, &b.siblings, &b.upper, &b.ledger_io).unwrap_or([Fa4::ZERO; RATE]),
        _ => {
            let mut ds = b.siblings.clone();
            ds.push(part_io(&b.payments, &b.payouts, true));
            recombine_io(&ds, &b.ledger_io, &b.upper)
        }
    }
}

/// The most payments one block holds (`cover::BLOCK_FIXED_SPEND_TX_COUNT`, 256 tag slots / 8; the node asserts the two are
/// equal). A block holds 0 … PAY of them in ONE root (V2-d).
pub const PAY: usize = 32;

fn lanes_at(w: &[Fa4], at: usize) -> Lanes {
    core::array::from_fn(|l| w[at + l])
}

impl BlockItems {
    /// ⭐ V2-b — a block from its payments' leaf preimages: item `p` is payment `p`, its tags `(nullifier, claim tag)` and its
    /// outputs `(out0, out1)` read at `tree_ssa::SPEND_BIND_OFFSETS`. `None` unless there are at most [`PAY`] of one length.
    /// The count is public today (the root's `NodeProof::payments`); V3's constant block shape hides it.
    #[must_use]
    pub fn from_payments(index: u64, payments: Vec<Vec<Fa4>>) -> Option<Self> {
        let (o0, o1, nf, t1) = crate::tree_ssa::SPEND_BIND_OFFSETS;
        let len = payments.first().map_or(t1 + RATE, Vec::len);
        if payments.len() > PAY || len < t1 + RATE || payments.iter().any(|w| w.len() != len) {
            return None;
        }
        let items = payments
            .iter()
            .map(|w| Item { tags: vec![lanes_at(w, nf), lanes_at(w, t1)], outputs: vec![lanes_at(w, o0), lanes_at(w, o1)] })
            .collect();
        Some(Self { index, items, payments, objects: Vec::new(), ledger_io: [Fa4::ZERO; RATE], payouts: Vec::new(), part: (0, 1), siblings: Vec::new(), upper: Vec::new(), refused: Vec::new(), refused_pay: Vec::new(), cert_list: Vec::new(), path: None, tie: None })
    }
}

/// ⭐ V2-b — a block root's io from its payments' preimages: `tree_ssa::kind_io_with` over `tree_of(PAY)` — the payments-only
/// root the node proves (`node.rs:578 prove_block_roots`), each leaf `sponge(preimage)`, each merge the sponge of its
/// children's ios, `FAN_IN` at a time.
#[must_use]
pub fn block_root_io(payments: &[Vec<Fa4>], ledger_io: &Lanes, payouts: &[Lanes]) -> Lanes {
    // an empty block has no root: its io is zero, and its span proof carries no root leaf for it
    let zero = [Fa4::ZERO; RATE];
    // ⭐ piece 3: one payout a PAID merge (`tree_ssa::paid_merges`), in level order, or none; any other count is no root's io (zero
    // never names one)
    if payments.is_empty() || (!payouts.is_empty() && payouts.len() != crate::tree_ssa::paid_merges(&crate::tree_ssa::block_tree(payments.len())).len()) {
        return zero;
    }
    let mut next = payouts.iter().copied();
    let mut pay = move || next.next().unwrap_or(zero);
    let mut level: Vec<Lanes> = payments.iter().map(|w| sponge_words(w)).collect();
    let (mut l, mut height) = (0usize, 0usize);
    while level.len() > 1 {
        // ⭐ FAN4: `tree_of`'s arity at this level; a merge of c ≥ 2 absorbs its c − 1 payouts in level order, a lift zero.
        // ⭐ U1h-B8c-2: a merge BETWEEN parts (its node past `PART_HEIGHT`) is unpaid — c − 1 zeros, as the root prover's
        // `payout_of` absorbs for a merge `paid_merges` does not name — so the list is drawn only at the paid ones
        height = crate::tree_ssa::up_height(height);
        let paid = height <= crate::tree_ssa::PART_HEIGHT;
        level = level
            .chunks(crate::tree_ssa::arity_at(l))
            .map(|c| if paid { crate::tree_ssa::merge_io_n(c, &paid_slots(c.len(), &mut pay)) } else { crate::tree_ssa::merge_io_n(c, &unpaid_slots(c.len())) })
            .collect();
        l += 1;
    }
    match level.pop() {
        Some(t) => crate::tree_ssa::merge_io(&[t, *ledger_io], &pay()), // `block_tree`: [payments, ledger], paid last
        None => zero,
    }
}

/// ⭐ SOLSTICE V3 WIDTH D5 — ONE RECORD'S SUBTREE io: the level-by-level merges over its ≤ 32 payments' leaf preimages, each
/// two-child merge absorbing the next of `payouts` (its own, level order, `tree_ssa::split_payouts`), a one-child merge zero.
/// `lift`: the block has more than one part, so this part is one of `tree_of`'s level-5 nodes and a short part is lifted there by
/// one-child merges (as `tree_of` does); a one-part block's part is `tree_of(n)`'s own root, never lifted. Zero for no payments.
#[must_use]
pub fn part_io(payments: &[Vec<Fa4>], payouts: &[Lanes], lift: bool) -> Lanes {
    let zero = [Fa4::ZERO; RATE];
    let mut next = payouts.iter().copied();
    let mut pay = move || next.next().unwrap_or(zero);
    let mut level: Vec<Lanes> = payments.iter().map(|w| sponge_words(w)).collect();
    if level.is_empty() {
        return zero;
    }
    let (mut height, mut l) = (0usize, 0usize);
    while level.len() > 1 || (lift && height < crate::tree_ssa::PART_HEIGHT) {
        // ⭐ FAN4: arity by level, c − 1 payouts a merge; the lift climbs the canonical heights (0 → 2 → 4 → 5)
        level = level.chunks(crate::tree_ssa::arity_at(l)).map(|c| crate::tree_ssa::merge_io_n(c, &paid_slots(c.len(), &mut pay))).collect();
        height = crate::tree_ssa::up_height(height);
        l += 1;
    }
    level[0]
}

/// ⭐ FAN4 — the payout openings a merge of `c` children absorbs, drawn in level order from `pay`: c − 1 of them, or one zero for a
/// one-child lift (`tree_ssa::pay_slots`).
fn paid_slots(c: usize, pay: &mut impl FnMut() -> Lanes) -> Vec<Lanes> {
    if c < 2 {
        return vec![[Fa4::ZERO; RATE]];
    }
    (0..c - 1).map(|_| pay()).collect()
}

/// ⭐ U1h-B8c-2 — the openings an UNPAID merge absorbs (one between parts): `tree_ssa::payout_of`'s zeros for a merge no key names.
fn unpaid_slots(c: usize) -> Vec<Lanes> {
    vec![[Fa4::ZERO; RATE]; c.saturating_sub(1).max(1)]
}

/// ⭐ D5 — THE BLOCK'S ROOT io FROM ITS RECORDS' SUBTREE ios: the merges above the parts (two-child ones absorbing `upper`'s
/// payouts in level order, the last of `upper` the ledger merge's), then `[payments, ledger]`. For one part it is
/// `merge_io([d_0, ledger], upper[0])` — exactly `block_root_io` over the block (pin
/// `v3w_the_records_recombine_to_the_blocks_root_io_at_every_width`).
#[must_use]
pub fn recombine_io(part_ios: &[Lanes], ledger_io: &Lanes, upper: &[Lanes]) -> Lanes {
    let zero = [Fa4::ZERO; RATE];
    if part_ios.is_empty() {
        return zero;
    }
    // ⭐ U1h-B8c-2: every merge between the parts is unpaid (zero, `tree_ssa::paid_merges`); the top beside the ledger absorbs the
    // block's top payout, `upper`'s last (`split_payouts_parts` gives `[top]`)
    let mut level: Vec<Lanes> = part_ios.to_vec();
    while level.len() > 1 {
        level = level.chunks(crate::tree_ssa::FAN_IN).map(|c| crate::tree_ssa::merge_io(c, &zero)).collect();
    }
    crate::tree_ssa::merge_io(&[level[0], *ledger_io], &upper.last().copied().unwrap_or(zero))
}

/// ⭐ SOLSTICE SC8b — ONE STEP OF A PART'S RECOMBINATION PATH (`recombine_io`'s pairing, read from part j upward): the sibling's io
/// (`None` where part j's node is an odd tail, lifted by a one-child merge that absorbs zero), whether part j's node is the RIGHT child,
/// and the payout that level's merge absorbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathStep {
    pub sibling: Option<Lanes>,
    pub right: bool,
    pub payout: Lanes,
}

/// ⭐⭐ SOLSTICE SC8b (lane speed5-b4, 2026-11-24) — PART `j`'s RECOMBINATION PATH: the log₂ k steps from its io to the parts' top, in
/// `recombine_io`'s exact pairing and payout order (level order, left to right), and the top (ledger) merge's payout. `None` for a `j`
/// past the parts. With it a part's custodian ties its part to the header's root io (`recombine_along`) holding log₂ k sibling ios,
/// never all k. SCALE: O(log k) a part. AI RESISTANCE: (a) the root io is a proof every node checks; the path is arithmetic on it.
#[must_use]
pub fn part_path(part_ios: &[Lanes], upper: &[Lanes], j: usize) -> Option<(Vec<PathStep>, Lanes)> {
    let zero = [Fa4::ZERO; RATE];
    if j >= part_ios.len() {
        return None;
    }
    // ⭐ U1h-B8c-2: the merges between parts are unpaid (zero at every step, `recombine_io`'s pairing); the top is `upper`'s last
    let mut level: Vec<Lanes> = part_ios.to_vec();
    let mut idx = j;
    let mut steps = Vec::new();
    while level.len() > 1 {
        let full = 2 * (idx / 2) + 1 < level.len();
        let sibling = full.then(|| level[idx ^ 1]);
        steps.push(PathStep { sibling, right: idx % 2 == 1, payout: zero });
        level = level.chunks(crate::tree_ssa::FAN_IN).map(|c| crate::tree_ssa::merge_io(c, &zero)).collect();
        idx /= 2;
    }
    Some((steps, upper.last().copied().unwrap_or(zero)))
}

/// ⭐ SC8b — the root io RECOMBINED FROM ONE PART along its path (`part_path`): equal to `recombine_io` over every part (pin
/// `sc8b_a_part_recombines_along_its_path_to_the_whole_recombination`).
#[must_use]
pub fn recombine_along(part_io: &Lanes, steps: &[PathStep], ledger_io: &Lanes, top: &Lanes) -> Lanes {
    let zero = [Fa4::ZERO; RATE];
    let mut cur = *part_io;
    for s in steps {
        cur = match s.sibling {
            Some(sb) if s.right => crate::tree_ssa::merge_io(&[sb, cur], &s.payout),
            Some(sb) => crate::tree_ssa::merge_io(&[cur, sb], &s.payout),
            None => crate::tree_ssa::merge_io(&[cur], &zero),
        };
    }
    crate::tree_ssa::merge_io(&[cur, *ledger_io], top)
}

/// ⭐ SC8b — the PUBLIC SHAPE of part `j`'s path among `k` parts: at each level, whether its node is paired (`true`: a sibling and a
/// paid merge) or an odd tail lifted by a one-child merge, and whether it is the right child — `part_path`'s structure without any io,
/// so a circuit's walk is fixed by (j, k) alone. Empty for `k ≤ 1` or `j ≥ k`.
#[must_use]
pub fn path_shape(j: usize, k: usize) -> Vec<(bool, bool)> {
    let mut out = Vec::new();
    if j >= k {
        return out;
    }
    let (mut len, mut idx) = (k, j);
    while len > 1 {
        let full = 2 * (idx / 2) + 1 < len;
        out.push((full, idx % 2 == 1));
        len = len.div_ceil(2);
        idx /= 2;
    }
    out
}

/// ⭐ SC8b — LEDGER `j`'s PATH in the block's ledger tree (`tree_ssa::ledger_tree`: the same binary pairing, every merge unpaid), so
/// a part's custodian ties its own slot ledger to the one ledger-tree io a header carries. `None` past the ledgers.
#[must_use]
pub fn ledger_path(ledger_ios: &[Lanes], j: usize) -> Option<Vec<PathStep>> {
    part_path(ledger_ios, &[], j).map(|(steps, _)| steps)
}

/// ⭐ SC8b — the top of a path from `io` (no final merge): a ledger path's top is the ledger tree's io.
#[must_use]
pub fn path_top(io: &Lanes, steps: &[PathStep]) -> Lanes {
    let zero = [Fa4::ZERO; RATE];
    let mut cur = *io;
    for s in steps {
        cur = match s.sibling {
            Some(sb) if s.right => crate::tree_ssa::merge_io(&[sb, cur], &s.payout),
            Some(sb) => crate::tree_ssa::merge_io(&[cur, sb], &s.payout),
            None => crate::tree_ssa::merge_io(&[cur], &zero),
        };
    }
    cur
}

#[cfg(test)]
mod sc8b_path_tests {
    use super::*;
    use p3_field::PrimeCharacteristicRing;

    /// ⭐ SC8b — for every width k ≤ 33 and every part j, the root io recombined along part j's path equals the whole recombination;
    /// a moved sibling, a swapped side or a moved payout changes it (each step binds).
    #[test]
    fn sc8b_a_part_recombines_along_its_path_to_the_whole_recombination() {
        let lane = |x: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64(x * 31 + i as u64 + 1)) };
        for k in 1..=33usize {
            let parts: Vec<Lanes> = (0..k).map(|i| lane(100 + i as u64)).collect();
            let upper: Vec<Lanes> = vec![lane(900)]; // ⭐ U1h-B8c-2: the merges between parts unpaid; `[top]`
            let ledger = lane(7);
            let whole = recombine_io(&parts, &ledger, &upper);
            for j in 0..k {
                let (steps, top) = part_path(&parts, &upper, j).expect("a path");
                assert_eq!(recombine_along(&parts[j], &steps, &ledger, &top), whole, "⛔ part {j} of {k} does not recombine along its path");
                if let Some(i) = steps.iter().position(|s| s.sibling.is_some()) {
                    let mut bad = steps.clone();
                    bad[i].right = !bad[i].right;
                    assert_ne!(recombine_along(&parts[j], &bad, &ledger, &top), whole, "⛔ a swapped side recombined");
                    let mut bad = steps.clone();
                    bad[i].payout = lane(5);
                    assert_ne!(recombine_along(&parts[j], &bad, &ledger, &top), whole, "⛔ a moved payout recombined");
                }
            }
            assert!(part_path(&parts, &upper, k).is_none(), "⛔ a path past the parts");
            for j in 0..k {
                let (steps, _) = part_path(&parts, &upper, j).expect("a path");
                let shape: Vec<(bool, bool)> = steps.iter().map(|s| (s.sibling.is_some(), s.right)).collect();
                assert_eq!(path_shape(j, k), shape, "⛔ part {j} of {k}: the public shape is not the path's");
            }
            // ⭐ SC8b step 3: the path-form LAST part (its full-step siblings, their payouts, then the ledger merge's) recombines to
            // the whole recombination
            if k >= 2 {
                let (steps, top) = part_path(&parts, &upper, k - 1).expect("the last part's path");
                let sibs: Vec<Lanes> = steps.iter().filter_map(|s| s.sibling).collect();
                let ups: Vec<Lanes> = steps.iter().filter(|s| s.sibling.is_some()).map(|s| s.payout).chain(std::iter::once(top)).collect();
                assert_eq!(path_form_root(&parts[k - 1], k, &sibs, &ups, &ledger), Some(whole), "⛔ the path-form last part of {k} does not recombine");
                assert_eq!(path_form_root(&parts[k - 1], k, &sibs[..sibs.len().saturating_sub(1)], &ups, &ledger).is_none(), !sibs.is_empty(), "⛔ a path short a sibling was taken");
            }
            // the ledger tree: every ledger's path tops at the one ledger-tree io
            let want = crate::tree_ssa::ledger_tree_io_of_ios(&parts).expect("a ledger tree io");
            for j in 0..k {
                let steps = ledger_path(&parts, j).expect("a ledger path");
                assert_eq!(path_top(&parts[j], &steps), want, "⛔ ledger {j} of {k} does not top at the ledger tree's io");
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Ev {
    t: Lanes,
    e: bool,
    k: bool,
    s: bool,
    w: bool,
    c: bool,
    /// ⭐ SOLSTICE V3 piece 1b: this tag occurs at an EARLIER slot of the block (it is in the block-local set)
    d: bool,
    /// ⭐ SOLSTICE V3 piece 1b: the loser's conflict is in the BLOCK-LOCAL set (an earlier item's tag, whatever its verdict), not the
    /// epoch tree
    cb: bool,
    /// ⛔ A-F125: this slot's item is an object the fold REFUSED (`BlockItems::refused`): it loses naming no conflict
    rf: bool,
    /// ⭐⭐ FIN-FOLD-WINDOW: the loser's conflict is a tag a lock certificate binds to ANOTHER payment (`BlockItems::
    /// certified_elsewhere`) — the third conflict kind (design §9.25, the circuit half). Bound to 0 until its list witness lands.
    cc: bool,
    /// ⭐⭐ FIN-CERT-LIST — the slot's conflict is the certified kind (a listed tag of an item that is not its certified payment); the
    /// circuit derives it from the list and the payment's own output, so it is never a loaded flag
    ca: bool,
}

/// The fold bits a slot carries in the circuit's flag load, in order `e, k, s, w, c, d, cb, rf, cc` — ONE constant every index
/// reads (⛔ A-F126: the item-end rule read the next slot's `s` at a literal stride 5 after the flags grew to 7, so the rule
/// that a loser names one conflict and a winner none was checked at the wrong slots).
const FL: usize = 9;


impl BlockItems {
    /// ⛔ A-F125 — EVERY item of the block in fold order: its payments' items, then its objects (`objects`, laid from
    /// [`OBJ_AT`]). `items` holds the payments only; a walker that read `items` alone skipped the objects, and one that was
    /// handed objects inside `items` too laid them twice (the node did: their second copy lost to the first).
    pub fn all_items(&self) -> impl Iterator<Item = &Item> {
        self.items.iter().chain(self.objects.iter())
    }

    /// ⭐⭐ U1h-B8c — the record's PAYOUT OPENINGS: one a paid merge whose payout this record carries ([`record_payout_count`]),
    /// in level order (the last part's last, the block's top); an opening this record does not carry (a fixture's empty list)
    /// reads zero, as its merge absorbs zero. Each nonzero one is a payout item ([`BlockItems::payout_items`]).
    #[must_use]
    // CHAIN-OBJECT: the openings are the block's own payout list (`Block::solstice_payouts`, bound through the root io its header
    // names, which the root proves); each leaf is a function of one of them and of the record's public shape
    pub fn payout_openings(&self) -> Vec<Lanes> {
        let z = [Fa4::ZERO; RATE];
        let count = record_payout_count(self.payments.len(), part_role(self.part));
        // a last part's top payout is the upper list's last (the ledger merge's opening, its path's end)
        let top = (part_role(self.part) >= 2).then(|| self.upper.last().copied().unwrap_or(z));
        (0..count)
            .map(|i| match top {
                Some(t) if i + 1 == count => t,
                _ => self.payouts.get(i).copied().unwrap_or(z),
            })
            .collect()
    }

    /// ⭐⭐ U1h-B8c-2b — the record's payout ITEMS, each with its slot index in the payout region: one a NONZERO opening (a zero
    /// opening names no prover and lays nothing), its one leaf the opening's note ([`payout_leaf`]). Whether it is LIVE (its leaf
    /// admitted) is the fold's: [`payout_live`] against the record's winning payments.
    #[must_use]
    pub fn payout_items(&self) -> Vec<(usize, Item)> {
        // ⭐⭐ SC9-PADS: a tied record's payouts are its listed leaves, every one an item (a zero-value one included: no count)
        if let Some(t) = &self.tie {
            return t.leaves.iter().enumerate().map(|(i, l)| (i, Item { tags: Vec::new(), outputs: vec![*l] })).collect();
        }
        self.payout_openings()
            .iter()
            .enumerate()
            .filter(|(_, o)| opening_nonzero(o))
            .map(|(i, o)| (i, Item { tags: Vec::new(), outputs: vec![payout_leaf(o)] }))
            .collect()
    }

    /// Every item in the record's slot order: the payments, the payouts, the objects (with each one's index into its region; a
    /// payout's is its slot in the payout region).
    /// ⛔ A-F125 / ⛔⛔ A-F173-ONE-VERDICT — did the fold step refuse this item by its OWN door (an object's `refused`, a payment's
    /// `refused_pay`)? A payout is never refused (its verdict is the funding bound's). The one predicate the native fold and the span
    /// proof's witness both read, so the record and the proof cannot hold two different refusals.
    fn item_refused(&self, region: Region, idx: usize) -> bool {
        match region {
            Region::Object => self.refused.contains(&idx),
            Region::Pay => self.refused_pay.contains(&idx),
            Region::Payout => false,
        }
    }

    fn walk_items(&self) -> Vec<(Region, usize, Item)> {
        let mut out: Vec<(Region, usize, Item)> = self.items.iter().cloned().enumerate().map(|(i, it)| (Region::Pay, i, it)).collect();
        out.extend(self.payout_items().into_iter().map(|(i, it)| (Region::Payout, i, it)));
        out.extend(self.objects.iter().cloned().enumerate().map(|(i, it)| (Region::Object, i, it)));
        out
    }
}

/// The region of a record's events an item lies in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Region {
    Pay,
    Payout,
    Object,
}

/// ⭐ U1h-B8c — the proving share a paid merge pays (`peg_arith::PROVING_SHARE_ATOMIC`, pinned equal in the node): what a payout
/// note holds.
pub const PAYOUT_SHARE: u64 = 1_500;

/// ⭐ U1h-B8c — the payouts a record carries: a whole block's every paid merge (its `n − 1` and the top beside the ledger: `n`), a
/// part below the last its in-part merges (`n − 1`), the LAST part its in-part merges and the block's top (`n`; one share each,
/// U1h-B8c-2b); none for an empty record. The merges between the parts are unpaid; which payouts are live is [`payout_live`].
#[must_use]
pub fn record_payout_count(payments: usize, role: usize) -> usize {
    match (payments, role) {
        (0, _) => 0,
        (n, 1) => n - 1,
        (n, _) => n,
    }
}

/// ⭐ U1h-B8c — A PAYOUT NOTE'S LEAF from its opening and its shares: `whir_rec_block::asset_note_cm(shares × PAYOUT_SHARE, USDm, o)`
/// — the commitment `ProverPayoutTx::credit_is_authorised` recomputes, a pure function of the opening the merge io absorbs and of
/// the record's public shape, so no producer can lay a payout leaf its opening does not make (the part fold derives it in circuit).
#[must_use]
pub fn payout_leaf_of(o: &Lanes, shares: u64) -> Lanes {
    let sk: usdm_decider::poseidon2_compress::Digest = core::array::from_fn(|i| u64::from(o[i].as_canonical_u32()));
    let cm = usdm_decider::whir_rec_block::asset_note_cm(shares * PAYOUT_SHARE, usdm_decider::whir_rec_block::USDM_ASSET_TAG, sk);
    core::array::from_fn(|i| Fa4::from_u64(cm[i]))
}

/// One merge's payout leaf (one share).
#[must_use]
pub fn payout_leaf(o: &Lanes) -> Lanes {
    payout_leaf_of(o, 1)
}

/// Is a payout opening nonzero (does it name a prover)? A zero opening is a merge nobody claimed: no item, no leaf.
#[must_use]
pub fn opening_nonzero(o: &Lanes) -> bool {
    o.iter().any(|x| *x != Fa4::ZERO)
}

/// ⭐⭐ U1h-B8c-2b — THE FUNDING BOUND: which of a record's payouts are LIVE. Payout `i` is live when its opening is nonzero and
/// the nonzero openings up to and including it number at most `winners`, the record's WINNING payments (each paid one proving
/// share in its fee, `peg_arith::proving_split`). So a record never creates more payout value than its own winners paid: a block
/// of dummies (every one loses at its seeded tag, `tree_ssa::dummy_tags`) or of double spends pays nothing, and an over-claim
/// keeps only the first `winners` in level order. A share no live payout claims is burned (the node credits no pool).
/// AI RESISTANT: (a) the part's fold proves it (`fold_builder`: the nonzero bits, a monotone prefix, `(W − L)(N − L) = 0` and `W −
/// L` in range), the native rule here is the same function. SCALE: one bit a payout slot of this record, `PAYOUT_SLOTS` at most.
#[must_use]
pub fn payout_live(openings: &[Lanes], winners: usize) -> Vec<bool> {
    let mut claimed = 0usize;
    openings
        .iter()
        .map(|o| {
            let nz = opening_nonzero(o);
            claimed += usize::from(nz);
            nz && claimed <= winners
        })
        .collect()
}

/// The bits that range `W − L` (winners less live payouts) in the part fold: `2^PAYOUT_RANGE_BITS > PAY`.
const PAYOUT_RANGE_BITS: usize = (usize::BITS - PAY.leading_zeros()) as usize;
const _: () = assert!(1usize << PAYOUT_RANGE_BITS > PAY, "W − L must range over 0 ..= PAY");

/// A block's events laid in their slots (without the fold's bits). `None` past the block's shape.
fn events_of(b: &BlockItems) -> Option<Vec<Ev>> {
    let mut out = Vec::with_capacity(EV);
    let mut tags = 0;
    let lay = |out: &mut Vec<Ev>, it: &Item, tags: &mut usize| -> Option<()> {
        if it.tags.is_empty() && it.outputs.is_empty() {
            return None;
        }
        *tags += it.tags.len();
        for (j, t) in it.tags.iter().chain(&it.outputs).enumerate() {
            out.push(Ev { t: *t, e: true, k: j < it.tags.len(), s: j > 0, w: false, c: false, d: false, cb: false, rf: false, cc: false, ca: false });
        }
        Some(())
    };
    for it in &b.items {
        lay(&mut out, it, &mut tags)?;
    }
    // ⭐⭐ U1h-B8c: the PAYOUT region from slot PAYOUT_AT, slot i payout i's — its derived leaf, no tag — when its opening is
    // nonzero, else empty (⭐ U1h-B8c-2b; whether a laid payout is live is the fold's, `payout_live`)
    if out.len() > PAYOUT_AT {
        return None;
    }
    out.resize(PAYOUT_AT, Ev::default());
    if b.tie.as_ref().map_or_else(|| record_payout_count(b.payments.len(), part_role(b.part)), |t| t.leaves.len()) > PAYOUT_SLOTS {
        return None;
    }
    for (i, it) in &b.payout_items() {
        out.resize(PAYOUT_AT + i, Ev::default());
        lay(&mut out, it, &mut tags)?;
    }
    // ⭐ V2-g: the OBJECT region from slot OBJ_AT, each object its own tags, then (⛔ A-F125) its credited notes' leaves. MEASURED
    // why (read 2026-11-24): with tags only, a record's leaves were its payments' outputs, so no note an object credits (a
    // peg-in's mint, a fill, a payout) had a leaf under the switch. The value an object credits is still its own door's; the
    // LEAF is the fold's, admitted only when the object wins (first wins over its tags), as a payment's outputs.
    if out.len() > OBJ_AT {
        return None;
    }
    out.resize(OBJ_AT, Ev::default());
    for o in &b.objects {
        lay(&mut out, o, &mut tags)?;
    }
    let outs = out.iter().filter(|x| x.e && !x.k).count();
    if out.len() > EV || tags > BLOCK_TAGS || outs > crate::span_chain::REC_LEAVES {
        return None;
    }
    out.resize(EV, Ev::default());
    Some(out)
}

/// ⭐ U1h-B8c — where a record's payout region starts: after its payments' slots (four a payment, at most [`PAY`]); it holds one
/// slot a payout the record carries, at most [`PAYOUT_SLOTS`].
pub const PAYOUT_AT: usize = 4 * PAY;
/// The payout region's slots: a whole block's `PAY` paid merges at most (a part's `PAY − 1`).
pub const PAYOUT_SLOTS: usize = PAY;
/// ⭐ V2-g — where a block's object region starts: after its payments' and its payouts' slots (U1h-B8c).
pub const OBJ_AT: usize = PAYOUT_AT + PAYOUT_SLOTS;
const O_DOMAIN: u32 = 0x4F42_4A31;

/// Domain of a record's certified-list digest ("CRT1").
const CERT_DOMAIN: u32 = 0x4352_5431;

/// The payment tag slots a record's certified digest covers: two a payment (a payment's events sit at `4p .. 4p + 4`, its two
/// tags first).
pub const CERT_SLOTS: usize = PAYOUT_AT / 2;

/// The tag slot of event slot `j` (`Some` for a payment's two tag slots only).
#[must_use]
pub fn cert_slot_of(j: usize) -> Option<usize> {
    (j < PAYOUT_AT && j % 4 < 2).then_some(j / 4 * 2 + j % 4)
}

/// ⭐⭐ FIN-CERT-LIST — the most certified entries one record's list holds (a record listing more refuses its fold: the overlay
/// trails, the cash layer never waits). Certificates ride only a conflict, so a record's window holds few.
pub const CERT_CAP: usize = 4;

/// ⭐⭐ FIN-CERT-LIST (B1) — the digest of a record's CERTIFIED LIST: `sponge([CERT_DOMAIN, 0…] ‖ (tag_k ‖ leaf_k) for k < CERT_CAP)`,
/// zero-padded. Every node derives the list from its own window (the ring by carrier height, the look-ahead), so a follower that
/// holds no part body states the same digest as the custodian — the record's leaf io binds it with no count revealed. `None` past
/// `CERT_CAP` entries.
#[must_use]
/// ⭐⭐ FIN-CERT-LIST — `1` when `d = 0`, else `0`: `z = 1 − d·inv`, `d·z = 0` (`inv` the prover's witness; a lie about it makes
/// `d·z ≠ 0` for a nonzero `d`, and for `d = 0` `z = 1` whatever it is).
fn is_zero_ext(b: &mut Builder, d: Ext) -> Ext {
    let v = b.ext_val(d);
    let inv = if v == Ea4::ZERO { Ea4::ZERO } else { v.inverse() };
    let iv = b.load_ext(inv);
    let p = b.mul(d, iv);
    let z = b.sub(Ext::ONE, p);
    b.assert_mul_add_zero(d, z, Ext::ZERO);
    z
}

/// `1` when the two lane words are equal, else `0` (one is-zero a lane, multiplied).
fn eq_lanes(b: &mut Builder, x: &[Addr; RATE], y: &[Addr; RATE]) -> Ext {
    let mut acc = Ext::ONE;
    for l in 0..RATE {
        let d = b.sub(base(x[l]), base(y[l]));
        let z = is_zero_ext(b, d);
        acc = b.mul(acc, z);
    }
    acc
}

/// The digest of a record with nothing certified (an empty list).
#[must_use]
pub fn cert_none_digest() -> Lanes {
    cert_list_digest(&[]).unwrap_or([Fa4::ZERO; RATE])
}

/// [`cert_none_digest`]'s general form.
#[must_use]
pub fn cert_list_digest(list: &[(Lanes, Lanes)]) -> Option<Lanes> {
    if list.len() > CERT_CAP {
        return None;
    }
    let mut w = vec![Fa4::ZERO; RATE];
    w[0] = Fa4::from_u32(CERT_DOMAIN);
    for k in 0..CERT_CAP {
        let (t, l) = list.get(k).copied().unwrap_or(([Fa4::ZERO; RATE], [Fa4::ZERO; RATE]));
        w.extend(t);
        w.extend(l);
    }
    Some(sponge_words(&w))
}

/// ⭐⭐ FIN-FOLD-WINDOW-FILL — the certified digest a verifier states for a record from its items alone (no fold run): payment p's
/// tag i sits at event slot 4p + i (`from_payments` lays `[nf, t1]` then its two outputs; the circuit pins the four slots), so it
/// is cert slot 2p + i when `certified_elsewhere` holds it. The same value `fold_span` reaches from its events (`certified_slots_of`).
#[must_use]
pub fn cert_digest_of_items(b: &BlockItems) -> Lanes {
    cert_list_digest(&b.cert_list).unwrap_or([Fa4::ZERO; RATE])
}

/// ⭐⭐ FIN-CERT-LIST — does the record's certified list make `it`'s spend of `t` lose? A listed tag with a leaf that is NOT this
/// item's first output: the certificate binds the tag to another payment.
#[must_use]
pub fn certified_away_by(list: &[(Lanes, Lanes)], t: &Lanes, it: &Item) -> bool {
    list.iter().any(|(ct, leaf)| ct == t && it.outputs.first() != Some(leaf))
}

/// ⭐⭐ FIN-CERT-LIST — is `t` listed, and is `it` the certified payment for it (its first output is the entry's leaf)?
#[must_use]
pub fn certified_own_by(list: &[(Lanes, Lanes)], t: &Lanes, it: &Item) -> bool {
    list.iter().any(|(ct, leaf)| ct == t && it.outputs.first() == Some(leaf))
}


/// ⭐ V2-g — what a block's header commits for its objects (`solstice_objects`): `sponge([domain, 0…] ‖ per object-region
/// slot: t ‖ [e + 2s + 4k, 0…])`. The span fold binds the object region's slots to it, so the objects' tags and (⛔ A-F125)
/// their credited notes' leaves are the block's.
#[must_use]
pub fn objects_digest(objects: &[Item]) -> Option<Lanes> {
    let b = BlockItems { index: 0, items: Vec::new(), payments: Vec::new(), objects: objects.to_vec(), ledger_io: [Fa4::ZERO; RATE], payouts: Vec::new(), part: (0, 1), siblings: Vec::new(), upper: Vec::new(), refused: Vec::new(), refused_pay: Vec::new(), cert_list: Vec::new(), path: None, tie: None };
    let ev = events_of(&b)?;
    Some(objects_digest_of(&ev))
}

#[cfg(test)]
std::thread_local!(static OBJECT_SPONGES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

fn objects_digest_of(ev: &[Ev]) -> Lanes {
    // The object region is padded independently of payments. The public
    // all-zero preimage needs no key construction after its first use.
    // events_of has already checked item shape and the block's bounds.
    static EMPTY: std::sync::OnceLock<Lanes> = std::sync::OnceLock::new();
    static RECENT: ObjectMemo = ObjectMemo::new([None; OBJECT_CACHE_SLOTS]);
    let slots = &ev[OBJ_AT..];
    if ev.len() == EV && slots.iter().all(|x| !x.e && !x.s && !x.k && x.t == [Fa4::ZERO; RATE]) {
        return *EMPTY.get_or_init(|| hash_object_slots(slots, &RECENT));
    }
    hash_object_slots(slots, &RECENT)
}

// O1-FOOTPRINT-REVIEWED: 64 fixed slots per process, each holding one
// BLAKE3 key and one digest. Only the exact ordered sponge input decides
// the key, using span_chain's canonical encoding. No note or tag is kept.
// A different fork is a different input. Eviction, contention or restart
// costs only recomputation. No lock is held across a sponge or a wait.
const OBJECT_CACHE_SLOTS: usize = 64;
type ObjectMemo = std::sync::Mutex<[Option<([u8; 32], Lanes)>; OBJECT_CACHE_SLOTS]>;

fn hash_object_slots(slots: &[Ev], recent: &ObjectMemo) -> Lanes {
    let mut words = Vec::with_capacity(1 + 2 * slots.len());
    let mut domain = [Fa4::ZERO; RATE];
    domain[0] = Fa4::from_u32(O_DOMAIN);
    words.push(domain);
    for x in slots {
        let mut flags = [Fa4::ZERO; RATE];
        flags[0] = Fa4::from_u32(u32::from(x.e) + 2 * u32::from(x.s) + 4 * u32::from(x.k));
        words.push(x.t);
        words.push(flags);
    }
    let key = crate::span_chain::lanes_key("MUSD usdm-agg object sponge v1", &words);
    let idx = usize::from(key[0]) % OBJECT_CACHE_SLOTS;
    // The index only chooses where to look. Compare the complete key.
    if let Ok(cache) = recent.try_lock() {
        if let Some((k, digest)) = cache[idx] {
            if k == key { return digest; }
        }
    }
    #[cfg(test)]
    OBJECT_SPONGES.with(|n| n.set(n.get() + 1));
    let digest = sponge_words(words.as_flattened());
    if let Ok(mut cache) = recent.try_lock() {
        cache[idx] = Some((key, digest));
    }
    digest
}

/// A block's record in TODAY's definitions (no change to the chain, the carriers or the wallets): its admitted tags in item
/// order and its winners' outputs in item order.
fn compact_of(ev: &[Ev]) -> (Vec<Lanes>, Vec<Lanes>) {
    let tags = ev.iter().filter(|x| x.e && x.k && x.w).map(|x| x.t).collect();
    let outs = ev.iter().filter(|x| x.e && !x.k && x.w).map(|x| x.t).collect();
    (tags, outs)
}

/// A filler for slot `j` of span `span` (an insertion laid and multiplied away): a domain image no tag meets but by a collision.
fn filler(span: u64, j: usize) -> Lanes {
    filler_tag((1 << 43) + span * (SPAN_FIXED_RECORDS * EV) as u64 + j as u64)
}

/// The fold's result for one span, and the witness its program lays.
#[derive(Debug)]
pub struct SpanFold {
    pub c_end: Lanes,
    pub imt_after: (Lanes, u64),
    pub s_root: Lanes,
    /// per block: (T, L, D)
    pub records: Vec<(Lanes, Lanes, Lanes)>,
    /// per block, the items that lost
    pub losers: Vec<Vec<usize>>,
    ev: Vec<Vec<Ev>>,
    ins: Vec<InsertWitness>,
    mem: Vec<MemberWitness>,
    /// ⭐ SOLSTICE V3 piece 1b: per slot, the BLOCK-LOCAL set's insertion (`e·k·(1 − d) ? t : filler`) and membership
    /// (`d ? t : low`) witnesses; the set is empty at each block's first slot
    bins: Vec<InsertWitness>,
    bmem: Vec<MemberWitness>,
    sorted: Vec<Lanes>,
    n_admitted: usize,
    /// per block: its admitted tags and its winners' outputs, in item order (the record in today's definitions)
    compact: Vec<(Vec<Lanes>, Vec<Lanes>)>,
    /// per block: its payments' leaf preimages (the root io's preimage)
    pay: Vec<Vec<Vec<Fa4>>>,
    /// `(C, (I, n))` before each block, then after the last (before the span step): 17 entries
    pub chain: Vec<(Lanes, (Lanes, u64))>,
    /// per block: its objects digest (`objects_digest`, what its header commits)
    pub objs: Vec<Lanes>,
    /// ⭐⭐ FIN-FOLD-WINDOW-BIND — per record, the digest of its certified list (`cert_list_digest` of `BlockItems::certified_elsewhere`):
    /// a public input of the record's statement (`block_fold_io`), recomputed by every verifier from the window's carried certificates.
    pub cert_ds: Vec<Lanes>,
    /// ⭐⭐ FIN-CERT-LIST — per record, its certified list (the circuit loads it, its digest is `cert_ds`)
    pub cert_lists: Vec<Vec<(Lanes, Lanes)>>,
    /// per block: its ledger node io (a witness, bound through its root io)
    pub ledgers: Vec<Lanes>,
    /// ⭐ piece 3 — per block: its merge provers' payout openings in level order, one a payment (zeros when it names none)
    pub payouts: Vec<Vec<Lanes>>,
    /// ⭐ V3 WIDTH D5 — per record: its part `(j, k)`, and for a last part its siblings' subtree ios and the payouts above
    pub parts: Vec<((usize, usize), Vec<Lanes>, Vec<Lanes>)>,
    /// ⭐ SC8b — per record: its part's path when it carries one (`BlockItems::path`)
    pub paths: Vec<Option<SpanPath>>,
    /// ⭐⭐ SC9-PADS — per record: its tie (`BlockItems::tie`) when it is a tied part
    pub ties: Vec<Option<TiedPart>>,
}

/// ⭐ V2-f — ONE BLOCK'S FOLD natively, the rule every node's canon step runs (the span fold's own, `fold_span`): items in
/// carried order; an item loses at its first tag the epoch tree holds; a winner's tags are inserted. Returns the record in
/// today's definitions — the admitted tags and the winners' outputs, in item order — and the losing items. `None` (the tree
/// untouched) when an item repeats a tag inside itself or the block is past its shape: its door refuses such a block.
pub fn fold_block_native(imt: &mut EpochImt, b: &BlockItems) -> Option<(Vec<Lanes>, Vec<Lanes>, Vec<usize>)> {
    events_of(b)?;
    for it in b.all_items() {
        let mut seen = std::collections::HashSet::new();
        if !it.tags.iter().all(|t| seen.insert(t.map(|x| x.as_canonical_u32()))) {
            return None;
        }
    }
    let (mut tags, mut outs, mut lost) = (Vec::new(), Vec::new(), Vec::new());
    // ⭐ SOLSTICE V3 piece 1b (design §9.9): a tag CONFLICTS when it is in the epoch tree or occurs in an EARLIER item of this
    // block, whatever that item's verdict — one shard's data alone, so the fold splits by shard in one round (the node's
    // `respend::decide_at_fold` takes the same rule under the switch)
    let mut earlier: std::collections::HashSet<[u32; RATE]> = std::collections::HashSet::new();
    let n_pay = b.items.len();
    // ⭐ U1h-B8c: in slot order — the payments, the record's payouts, the objects; `lost` keeps its old numbering (payments then
    // objects). ⭐ U1h-B8c-2b: a payout has no tag; its leaf is admitted only while the record's nonzero payouts so far number at
    // most its WINNING payments (`payout_live`; every payment precedes every payout, so the count is final when they come)
    let (mut winners, mut claimed) = (0usize, 0usize);
    for (region, idx, it) in b.walk_items() {
        if region == Region::Payout {
            claimed += 1;
            // ⭐⭐ SC9-PADS: a tied record's listed leaf is credited as given (the tie priced it)
            if b.tie.is_some() || claimed <= winners {
                outs.extend(it.outputs.iter().copied());
            }
            continue;
        }
        // FIN-FOLD-WINDOW: a payment loses to a certificate binding one of its tags to another payment (an object is not a spend)
        let certified_away = region != Region::Object && it.tags.iter().any(|t| certified_away_by(&b.cert_list, t, &it));
        let conflicted = certified_away
            || it.tags.iter().any(|t| {
                imt.member(t).is_some() || (earlier.contains(&t.map(|x| x.as_canonical_u32())) && !(region == Region::Pay && certified_own_by(&b.cert_list, t, &it)))
            });
        for t in &it.tags {
            earlier.insert(t.map(|x| x.as_canonical_u32()));
        }
        // ⛔ A-F125: an object the fold refused loses as a conflicted item does (its tags still enter the block-local set above)
        // ⛔⛔ A-F173-ONE-VERDICT: and so does a payment whose own door the fold step refused (`refused_pay`, one rule: `item_refused`)
        let refused = b.item_refused(region, idx);
        if conflicted || refused {
            lost.push(if region == Region::Object { n_pay + idx } else { idx });
            continue;
        }
        for t in &it.tags {
            imt.insert(t)?;
            tags.push(*t);
        }
        winners += usize::from(region == Region::Pay);
        outs.extend(it.outputs.iter().copied());
    }
    Some((tags, outs, lost))
}

/// ⭐ V1-b — THE FOLD NATIVELY over one whole aligned span, from `(C_start, the epoch tree)`: the same first-wins rule as
/// `decide_at_fold`, the tree stepped. `None` when `blocks` is not one whole aligned span or a block is not of the shape (a
/// block holding an item with a repeated tag is not: its door refuses it).
pub fn fold_span(c_start: &Lanes, imt: &mut EpochImt, blocks: &[BlockItems]) -> Option<SpanFold> {
    fold_span_why(c_start, imt, blocks).ok()
}

/// A filler slot's insertion witness (`insert_witness_only`: insert, read the paths, roll back; about 76 Poseidon2 compressions in a
/// 2^19 tree). The witness feeds only the circuit ([`fold_build`]'s `emit_insert`), never the fold's state or any refusal of it.
/// ⭐ SPAN-WITNESS-DOUBLE (lane speed5-tests, 2026-12-11): on an armed simulator thread no circuit runs (SPAN-IO-DOUBLE states each
/// part's io from [`part_statement`]), so a filler's witness is an empty placeholder and the tree is never touched. MEASURED why
/// (`sample` of the ecosystem run of 3d4596f20): `fold_span_why`'s filler witnesses on the epoch tree and the block set were the
/// broadest remaining cost, in 9 of the 12 slowest tests (up to 2,341 samples in one). Unarmed (every real node, every build without
/// the `sim-double` feature) this is `insert_witness_only`, byte for byte. Held by
/// `tests::span_witness_double_folds_the_same_span_with_no_filler_witness`.
// Evaluate the domain hash only when building an actual insertion witness.
// An all-padding span used to derive 16,384 values the simulated prover discarded.
fn filler_witness(tree: &mut EpochImt, span: u64, slot: usize) -> Option<InsertWitness> {
    if crate::tree_ssa::sim_double_armed() {
        let zero = [Fa4::ZERO; RATE];
        return Some(InsertWitness { low_index: 0, low: crate::epoch_imt::ImtLeaf { value: zero, next_value: zero, next_index: 0 }, low_path: Vec::new(), new_path: Vec::new() });
    }
    tree.insert_witness_only(&filler(span, slot))
}

/// [`fold_span`] with the REASON it did not hold: the one implementation, each refusal named (fixed strings; no tag, value or index).
/// ⛔ A-F192 (lane o1, 2026-12-01): MEASURED (Solstice btc-bridge lap, aebb75264 / f7330aeee) every span a real node closed failed this
/// fold in ~20 ms while whole, aligned, contiguous and rooted ("the native fold did not hold here (16 block(s) of 16 … 16 with a root)"),
/// and `None` said nothing of which of its ~20 refusals it was.
pub fn fold_span_why(c_start: &Lanes, imt: &mut EpochImt, blocks: &[BlockItems]) -> Result<SpanFold, &'static str> {
    if blocks.len() != SPAN_FIXED_RECORDS
        || blocks[0].index % SPAN_FIXED_RECORDS as u64 != 0
        || blocks.iter().enumerate().any(|(j, b)| b.index != blocks[0].index + j as u64)
    {
        return Err("not one whole aligned span");
    }
    for b in blocks {
        for it in b.all_items() {
            let mut seen = std::collections::HashSet::new();
            if !it.tags.iter().all(|t| seen.insert(t.map(|x| x.as_canonical_u32()))) {
                return Err("an item repeats one of its own tags");
            }
        }
    }
    let span = span_of(blocks[0].index);
    let mut c = *c_start;
    let mut chain: Vec<(Lanes, (Lanes, u64))> = Vec::with_capacity(SPAN_FIXED_RECORDS + 1);
    let (mut ev_all, mut ins, mut mem, mut records, mut losers, mut admitted) = (vec![], vec![], vec![], vec![], vec![], vec![]);
    let (mut bins, mut bmem): (Vec<InsertWitness>, Vec<MemberWitness>) = (vec![], vec![]);
    // the block-local set's empty tree, built once a span and cloned at each block (an epoch tree is 2^19 digests to build)
    let empty_block_set = EpochImt::unseeded(); // ⛔ A-F192: the block set starts EMPTY, never with the epoch tree's dummy seed
    let mut compact: Vec<(Vec<Lanes>, Vec<Lanes>)> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut pay: Vec<Vec<Vec<Fa4>>> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut objs: Vec<Lanes> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut cert_ds: Vec<Lanes> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut cert_lists: Vec<Vec<(Lanes, Lanes)>> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut ledgers: Vec<Lanes> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut payouts: Vec<Vec<Lanes>> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut parts: Vec<((usize, usize), Vec<Lanes>, Vec<Lanes>)> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut paths: Vec<Option<SpanPath>> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut ties: Vec<Option<TiedPart>> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    for (r, b) in blocks.iter().enumerate() {
        chain.push((c, (imt.root(), imt.count())));
        let mut ev = events_of(b).ok_or("a block's events do not read (events_of)")?;
        let mut lost_here = Vec::new();
        // the fold, item by item: an item loses at its first CONFLICTED tag — in the epoch tree, or in an EARLIER item of this
        // block whatever its verdict (⭐ SOLSTICE V3 piece 1b, `fold_block_native`'s rule). ⛔ THE CIRCUIT does not prove the
        // second kind yet (a conflict on an earlier LOSER's tag is no member of the epoch tree): until the block-local set lands in
        // `fold_builder`, a span holding such a block has no proof here (the overlay only trails; the cash layer never waits)
        let mut earlier: std::collections::HashSet<[u32; RATE]> = std::collections::HashSet::new();
        let mut bset = empty_block_set.clone();
        let mut at = 0usize;
        let mut last_region = Region::Pay;
        // ⭐ U1h-B8c-2b: the witnesses are laid SLOT BY SLOT (the program reads `ins[r·EV + j]` at slot j), so a region's gap — the
        // unused payment slots before PAYOUT_AT, a zero opening's payout slot, the unused payout slots before OBJ_AT — gets its
        // filler witnesses before the next item's; laid item by item, the next item's witnesses sat at the gap's slots
        let rec0 = ins.len();
        let (mut winners, mut claimed) = (0usize, 0usize);
        let pad_to = |to: usize, ins: &mut Vec<InsertWitness>, mem: &mut Vec<MemberWitness>, bins: &mut Vec<InsertWitness>, bmem: &mut Vec<MemberWitness>, imt: &mut EpochImt, bset: &mut EpochImt| -> Option<()> {
            while ins.len() - rec0 < to {
                let slot = r * EV + (ins.len() - rec0);
                ins.push(filler_witness(imt, span, slot)?);
                mem.push(imt.member(&low_sentinel())?);
                bins.push(filler_witness(bset, span, slot)?);
                bmem.push(bset.member(&low_sentinel())?);
            }
            Some(())
        };
        for (ii, (region, idx, it)) in b.walk_items().into_iter().enumerate() {
            // ⭐ U1h-B8c: the payouts' events start at PAYOUT_AT (payout i at PAYOUT_AT + i), the objects' at OBJ_AT (`events_of`)
            if region == Region::Payout {
                at = PAYOUT_AT + idx;
            } else if region != last_region {
                at = OBJ_AT;
            }
            last_region = region;
            pad_to(at, &mut ins, &mut mem, &mut bins, &mut bmem, imt, &mut bset).ok_or("a filler witness before an item did not build")?;
            // the old numbering for `lost_here` (payments, then objects; a payout has no tag, so it never loses)
            let ii = if region == Region::Object { b.items.len() + idx } else { ii.min(b.items.len()) };
            let it = &it;
            let n_it = it.tags.len() + it.outputs.len();
            let key = |t: &Lanes| t.map(|x| x.as_canonical_u32());
            let dup: Vec<bool> = it.tags.iter().map(|t| earlier.contains(&key(t))).collect();
            // ⭐⭐ FIN-FOLD-WINDOW: a payment tag a carried certificate binds to another payment (`certified_elsewhere`) — the
            // third conflict kind; it is named first (it needs no membership witness), then the epoch tree, then the block set
            let certified = |t: &Lanes| region == Region::Pay && certified_away_by(&b.cert_list, t, it);
            // FIN-CERT-LIST: the certified payment's own listed tag — an earlier in-block spend of it does not beat it
            let own = |t: &Lanes| region == Region::Pay && certified_own_by(&b.cert_list, t, it);
            let listed = |t: &Lanes| region == Region::Pay && b.cert_list.iter().any(|(ct, _)| ct == t);
            let conflict = it
                .tags
                .iter()
                .position(|t| certified(t))
                .or_else(|| it.tags.iter().position(|t| imt.member(t).is_some() || (earlier.contains(&key(t)) && !own(t))));
            // a conflict is named in the epoch tree when the tag is there, else in the block-local set (a certified one in neither)
            let conflict_in_block = conflict.is_some_and(|j| !certified(&it.tags[j]) && imt.member(&it.tags[j]).is_none());
            for t in &it.tags {
                earlier.insert(key(t));
            }
            // ⛔ A-F125: a refused object loses; it names no conflict when it has none (`rf`), else its conflict as any loser
            // ⛔⛔ A-F173-ONE-VERDICT: a refused payment the same (`item_refused`, the native fold's own predicate)
            let refused = b.item_refused(region, idx);
            let rf = refused && conflict.is_none();
            // ⭐ U1h-B8c-2b: a payout (no tag, no conflict) wins exactly when it is live (`payout_live`), and never counts as lost
            // CHAIN-OBJECT: the openings are the block's own payout list (`Block::solstice_payouts`, bound through its root io) and
            // the winners the block's own payments' verdicts; every node folds the same carried block to the same bits
            // ⭐⭐ SC9-PADS: a tied record's listed leaf always wins — the tie priced it (share · live), so no winners bound applies
            let w = if region == Region::Payout && b.tie.is_some() {
                true
            } else if region == Region::Payout {
                claimed += 1;
                claimed <= winners
            } else {
                conflict.is_none() && !refused
            };
            winners += usize::from(region == Region::Pay && w);
            for (j, x) in ev[at..at + n_it].iter_mut().enumerate() {
                x.w = w;
                x.c = conflict == Some(j);
                x.d = dup.get(j).copied().unwrap_or(false);
                // FIN-CERT-LIST: `cc` = the tag is LISTED (the circuit computes it); the certified conflict kind is a listed tag of an
                // item that is NOT its certified payment
                x.cc = j < it.tags.len() && listed(&it.tags[j]);
                let away = j < it.tags.len() && certified(&it.tags[j]);
                x.ca = x.c && away;
                x.cb = x.c && conflict_in_block && !away;
                x.rf = rf;
            }
            if !w && region != Region::Payout {
                lost_here.push(ii);
            }
            // the witnesses, slot by slot in this item, against the tree as it stands
            for x in &ev[at..at + n_it] {
                let slot = r * EV + (ins.len() - rec0);
                let a = x.e && x.k && x.w;
                ins.push(if a { imt.insert(&x.t).ok_or("a winning tag did not insert into the epoch tree")? } else { filler_witness(imt, span, slot).ok_or("a filler did not witness into the epoch tree")? });
                if a {
                    admitted.push(x.t);
                }
                mem.push(if x.c && !x.cb && !x.ca { imt.member(&x.t).ok_or("a conflicted tag is no member of the epoch tree")? } else { imt.member(&low_sentinel()).ok_or("the epoch tree's low sentinel is no member")? });
                // the block-local set: every tag of the block enters it (an earlier occurrence is a member instead)
                let fresh = x.e && x.k && !x.d;
                // ⛔ A-F192 (lane o1, 2026-12-01): WHICH of the block set's three refusals a fresh tag met, and in which region. MEASURED
                // why (run 26, a25044885, both nodes of three rigs): every span past ~32 ended "a fresh tag did not insert into the block
                // set" in 20-55 ms, and reading the fold did not decide the cause — the in-block repeat set (`earlier`) is filled for
                // every item before the next item reads it, so a held tag should never be fresh. Fixed phrases only: no tag leaves.
                if fresh && bset.member(&x.t).is_some() {
                    return Err(match region {
                        Region::Pay => "a payment's fresh tag was already in the block set (the in-block repeat check missed it)",
                        Region::Object => "an object's fresh tag was already in the block set (the in-block repeat check missed it)",
                        Region::Payout => "a payout's fresh tag was already in the block set (the in-block repeat check missed it)",
                    });
                }
                if fresh && crate::epoch_imt::ord(&x.t) >= crate::epoch_imt::ord(&high_sentinel()) {
                    return Err(match region {
                        Region::Pay => "a payment's tag is at or past the block set's high sentinel",
                        Region::Object => "an object's tag is at or past the block set's high sentinel",
                        Region::Payout => "a payout's tag is at or past the block set's high sentinel",
                    });
                }
                bins.push(if fresh { bset.insert(&x.t).ok_or("a fresh tag did not insert into the block set (full, or no lower neighbour)")? } else { filler_witness(&mut bset, span, slot).ok_or("a filler did not witness into the block set")? });
                bmem.push(if x.d { bset.member(&x.t).ok_or("a repeated tag is no member of the block set")? } else { bset.member(&low_sentinel()).ok_or("the block set's low sentinel is no member")? });
            }
            at += n_it;
        }
        pad_to(EV, &mut ins, &mut mem, &mut bins, &mut bmem, imt, &mut bset).ok_or("a filler witness to the record's end did not build")?;
        let (ct, cl) = compact_of(&ev);
        if b.payments.len() > PAY {
            return Err("a block holds more payments than a record");
        }
        let (t, l, d) = (tags_digest(&ct), leaves_root(&cl).ok_or("a record's leaves have no root (leaves_root)")?, record_root_io(b));
        if part_role(b.part) == 0 && !b.payouts.is_empty() && b.payouts.len() != b.payments.len() {
            return Err("a first part's payouts and payments differ in number");
        }
        if part_role(b.part) >= 2 {
            if b.path.is_some() {
                // ⭐ SC8b: a path-form last part names its path's full-step siblings and their payouts, then the ledger merge's
                let full = path_shape(b.part.1 - 1, b.part.1).iter().filter(|s| s.0).count();
                if b.siblings.len() != full || b.upper.len() != full + 1 {
                    return Err("a path-form last part names siblings or uppers of the wrong width");
                }
            } else if b.siblings.len() + 1 != b.part.1 {
                return Err("a last part names other than its k - 1 siblings"); // a last part names exactly its k − 1 siblings
            }
        }
        parts.push((b.part, b.siblings.clone(), b.upper.clone()));
        paths.push(b.path.clone());
        ties.push(b.tie.clone());
        pay.push(b.payments.clone());
        ledgers.push(b.ledger_io);
        payouts.push(if b.payouts.is_empty() && part_role(b.part) == 0 { vec![[Fa4::ZERO; RATE]; b.payments.len()] } else { b.payouts.clone() });
        compact.push((ct, cl));
        c = record_step_of(&c, &l, &t, b.index);
        records.push((t, l, d));
        objs.push(objects_digest_of(&ev));
        cert_ds.push(cert_list_digest(&b.cert_list).ok_or("a record's certificate list has no digest")?);
        cert_lists.push(b.cert_list.clone());
        losers.push(lost_here);
        ev_all.push(ev);
    }
    chain.push((c, (imt.root(), imt.count())));
    let tree = SortedSpan::build(&admitted).ok_or("the span's admitted tags do not build a sorted span")?;
    let s_root = tree.root();
    c = span_step_of(&c, &s_root, span);
    Ok(SpanFold {
        c_end: c,
        imt_after: (imt.root(), imt.count()),
        s_root,
        records,
        losers,
        ev: ev_all,
        ins,
        mem,
        bins,
        bmem,
        sorted: tree.leaves().to_vec(),
        n_admitted: admitted.len(),
        compact,
        pay,
        chain,
        objs,
        cert_ds,
        cert_lists,
        ledgers,
        payouts,
        parts,
        paths,
        ties,
    })
}

/// The words of the epoch span `span` lies in (`whir_rec_block::epoch_words`): every payment of the span states them, so a
/// payment proven for another epoch's tag folds in no span of this one (the epoch join `verify_block_root` makes).
#[must_use]
pub fn epoch_lanes(span: u64) -> Lanes {
    let e = span / crate::span_chain::EPOCH_FIXED_SPANS as u64;
    let d = usdm_decider::whir_rec_block::epoch_words(e);
    core::array::from_fn(|l| Fa4::from_u64(d[l]))
}

/// Where a payment's epoch words sit in its leaf preimage: the spend bind's eighth digest.
const EPOCH_AT: usize = 57;

/// ⭐⭐ SOLSTICE SC9b (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC9b DESIGN") — THE PUBLIC FORM of an epoch tree's state
/// `(I, n)`: `(H(I ‖ n), 0)`. Every statement, every span proof's chain and every adopter's held state carry this form, so no
/// reader outside a part's custody learns a record's tag count (a mid-epoch root is published nowhere, so `n` cannot be tried
/// against it); the clear root is stated only at an epoch's close ([`epoch_close_io`]). The prover keeps `(I, n)`.
#[must_use]
pub fn public_state(st: &(Lanes, u64)) -> (Lanes, u64) {
    let mut w: Vec<Fa4> = st.0.to_vec();
    w.push(Fa4::from_u64(st.1));
    (sponge_words(&w), 0)
}

/// ⭐⭐ SC9b — an epoch-closing span's CLOSE statement: [`span_close_io`]'s words, then the span's end state in public form `d_16`,
/// the epoch tree's root `I_end` it opens to (the combined close and every wallet's view read it) and the epoch's PAYING count `w`
/// (its tag count past the seeded start, a payment's eight tags a count) — one number an epoch (the protocol's total at one shard).
#[must_use]
pub fn epoch_close_io(c16: &Lanes, c_end: &Lanes, ts: &[Lanes], span: u64, d16: &Lanes, i_end: &Lanes, w: u64) -> Lanes {
    let mut words: Vec<Fa4> = c16.iter().chain(c_end).copied().collect();
    for t in ts {
        words.extend(t);
    }
    words.extend(span_aux(span));
    words.extend(d16);
    words.extend(i_end);
    words.push(Fa4::from_u64(w));
    sponge_words(&words)
}

/// Is `span` an epoch's last span (its close states the epoch tree's root)?
#[must_use]
pub fn closes_epoch(span: u64) -> bool {
    let es = crate::span_chain::EPOCH_FIXED_SPANS as u64;
    span % es == es - 1
}

/// The statement a node checks for a span: from the values it holds and the blocks' committed digests.
#[must_use]
pub fn span_fold_io(c_start: &Lanes, c_end: &Lanes, before: &(Lanes, u64), after: &(Lanes, u64), ds: &[Lanes], objs: &[Lanes], certs: &[Lanes], span: u64) -> Lanes {
    let mut w: Vec<Fa4> = c_start.iter().chain(c_end).chain(&before.0).copied().collect();
    w.push(Fa4::from_u64(before.1));
    w.extend(after.0);
    w.push(Fa4::from_u64(after.1));
    for d in ds {
        w.extend(d);
    }
    for o in objs {
        w.extend(o);
    }
    for c in certs {
        w.extend(c); // FIN-FOLD-WINDOW-BIND: every record's certified tag slots, the verifier's own from its window
    }
    w.extend(span_aux(span));
    w.extend(epoch_lanes(span));
    for r in 0..SPAN_FIXED_RECORDS as u64 {
        w.extend(end_aux(span * SPAN_FIXED_RECORDS as u64 + r));
    }
    sponge_words(&w)
}

/// ⭐ V2-c — one BLOCK's fold statement: `sponge(C_r ‖ C_r+1 ‖ I_r ‖ n_r ‖ I_r+1 ‖ n_r+1 ‖ R_b ‖ T_r ‖ end_aux(index) ‖ epoch)`.
/// The node holds `(C, I, n)` at the span's start and reads `R_b` from the block's header; the intermediate values come with
/// the span proof and are checked by the chain of statements (each block's end is the next one's start, the last the close's).
#[must_use]
#[allow(clippy::too_many_arguments)]
/// ⭐ V3 WIDTH D5: `siblings` — a block's last part also states its k − 1 siblings' subtree ios (empty for every other record, so a
/// whole block's statement is today's byte for byte).
pub fn block_fold_io(c0: &Lanes, c1: &Lanes, before: &(Lanes, u64), after: &(Lanes, u64), root_io: &Lanes, obj_d: &Lanes, cert_d: &Lanes, t: &Lanes, index: u64, span: u64, siblings: &[Lanes]) -> Lanes {
    let mut w: Vec<Fa4> = c0.iter().chain(c1).chain(&before.0).copied().collect();
    w.push(Fa4::from_u64(before.1));
    w.extend(after.0);
    w.push(Fa4::from_u64(after.1));
    w.extend(root_io);
    w.extend(obj_d);
    w.extend(cert_d); // FIN-FOLD-WINDOW-BIND: the record's certified list, recomputed by the verifier from the window
    w.extend(t);
    w.extend(end_aux(index));
    w.extend(epoch_lanes(span));
    for d in siblings {
        w.extend(d);
    }
    sponge_words(&w)
}

/// ⭐ V2-c — the span's CLOSE statement: `sponge(C_16 ‖ C_end ‖ T_0..T_15 ‖ span_aux)`: the sorted root over every tag the
/// sixteen records' `T` commit, and the span step.
#[must_use]
pub fn span_close_io(c16: &Lanes, c_end: &Lanes, ts: &[Lanes], span: u64) -> Lanes {
    let mut w: Vec<Fa4> = c16.iter().chain(c_end).copied().collect();
    for t in ts {
        w.extend(t);
    }
    w.extend(span_aux(span));
    sponge_words(&w)
}

/// Which program [`fold_builder`] lays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// the whole span in one program (the reference)
    Span,
    /// one block's transition
    Block(usize),
    /// the span's close
    Close,
}

fn arr(v: &[Addr]) -> [Addr; RATE] {
    v[..RATE].try_into().expect("eight lanes")
}

/// ⛔ A-F192 (lane eco, 2026-12-08) — A WINNING PAYMENT STATES THE SPAN'S EPOCH: `w_p · (epoch_l − ew_l) = 0` on every lane, `w_p`
/// the winner flag of payment p's first slot (slot 4p, flag 3 of `FL` in `fold_builder`'s flag load `fa`), proven there from the
/// conflict and refusal flags. A loser admits no tag and no leaf and pays nothing, and the native fold never reads its epoch; a
/// padded part's dummy states `tree_ssa::DUMMY_EPOCH` on purpose (its leaf proves its key absent at every leaf slot) and loses at
/// its seeded tag. MEASURED: held to EVERY payment (`assert_eq`), no padded part could lay, so no span ever proved (the audit,
/// docs/AF192-SPAN-NEVER-PROVES-DEEP-AUDIT-20261208.md). Degree 2; RATE constraints a payment.
fn assert_winners_state_epoch(b: &mut Builder, pwa: &[Vec<Addr>], fa: &[Addr], ew: &[Addr; RATE]) {
    for (p, wa) in pwa.iter().enumerate() {
        let wp = base(fa[FL * (4 * p) + 3]);
        for l in 0..RATE {
            let de = b.sub(base(wa[EPOCH_AT + l]), base(ew[l]));
            b.assert_mul_add_zero(wp, de, Ext::ZERO);
        }
    }
}

fn boolean(b: &mut Builder, x: Ext) {
    let nx = b.sub(Ext::ZERO, x);
    b.assert_mul_add_zero(x, x, nx);
}

/// A lie for the tamper pins: flip slot `(block, slot)`'s winner bit, or its conflict bit.
#[derive(Clone, Copy, Debug)]
pub enum Lie {
    Win(usize, usize),
    Conflict(usize, usize),
    /// ⭐ SOLSTICE V3 piece 1b: flip a slot's earlier-occurrence bit `d`
    Dup(usize, usize),
    /// ⭐ SOLSTICE V3 piece 1b: flip a slot's block-conflict bit `cb`
    BlockConflict(usize, usize),
    /// ⭐⭐ FIN-FOLD-WINDOW: flip a slot's certified-away bit `cc`
    Certified(usize, usize),
    /// ⭐⭐ FIN-CERT-LIST (B4): CENSOR the payment whose tag slot is `(r, j)` — every slot of its item made a loser, and that listed tag
    /// named its conflict, with no tree or block witness (what a prover would do to drop a certified payment its payee holds final)
    Censor(usize, usize),
    /// ⛔⛔ A-F173-ONE-VERDICT: flip slot `(block, slot)`'s refused bit `rf` alone
    Rf(usize, usize),
    /// ⛔⛔ A-F173-ONE-VERDICT: REFUSE the payment whose slot is `(r, j)` by `rf` (every slot of it a loser, refused) — what a prover
    /// would do to drop a payment the body-folding nodes credited
    Refuse(usize, usize),
    /// ⛔⛔ A-F173-ONE-VERDICT: call the REFUSED payment whose slot is `(r, j)` a winner (every slot of it won, `rf` off) — what a
    /// prover would do to credit a payment the body-folding nodes refused
    Unrefuse(usize, usize),
}

/// ⭐ V1-b — THE SPAN FOLD's program. `before` is the epoch tree the span starts from (the node's own; the empty tree at an
/// epoch's first span). Returns the builder and the statement's values.
#[allow(clippy::too_many_lines)]
pub fn span_fold_builder(c_start: &Lanes, before: &(Lanes, u64), f: &SpanFold, span: u64, lie: Option<Lie>) -> Builder {
    fold_builder(Mode::Span, c_start, before, f, span, lie)
}

/// ⭐ V2-c — the fold's programs: the whole span, one block's transition, or the span's close (see [`Mode`]).
pub fn fold_builder(mode: Mode, c_start: &Lanes, before: &(Lanes, u64), f: &SpanFold, span: u64, lie: Option<Lie>) -> Builder {
    fold_build(Builder::new(), mode, c_start, before, f, span, lie)
}

/// ⭐ VALUES-ONLY (lane speed5-tests, 2026-12-11; user that day: "I need to be able to run infinite proofs. Thats what the netsim is
/// for so we can prove instantly without real chain work"): [`fold_builder`]'s ONE body on a [`Builder::values_only`] — every
/// value, every read-check (`mismatch`) and the statement, no operation recorded. The simulator's span double reads exactly those
/// (`prove_span_uncached`), so it runs the same checks the real prover's builder runs and holds no program. MEASURED why
/// (`net/results.tsv`, 12-11 03:28, `[span-prover] span 32 proven: … bytes in 314860–412081 ms` in every quick proof that reached
/// a span): with WHIR already doubled, the span double still built all 17 parts' programs op by op. Held to `fold_builder` by
/// `tests::span_values_only_builder_is_fold_builders_statement_and_checks`.
pub fn fold_builder_values(mode: Mode, c_start: &Lanes, before: &(Lanes, u64), f: &SpanFold, span: u64, lie: Option<Lie>) -> Builder {
    fold_build(Builder::values_only(), mode, c_start, before, f, span, lie)
}

/// The statement a span part proves, from the native fold alone: the one function [`fold_build`] states (its `public_vals`, which
/// its circuit then asserts its own recomputation equals) and the span double reads (lane speed5-tests 2026-12-11, SPAN-IO-DOUBLE).
/// Its start is the mode's own (`f.chain[r]` for a block, `f.chain[16]` for the close, the given start for the whole span), so a
/// caller passes the span's start whatever the mode.
/// ⭐⭐ SC9b: every statement names the tree state in its public form; an epoch's close also its root and paying count.
pub fn part_statement(mode: Mode, c_start: &Lanes, before: &(Lanes, u64), f: &SpanFold, span: u64) -> Lanes {
    let (c_start, before): (Lanes, (Lanes, u64)) = match mode {
        Mode::Span => (*c_start, *before),
        Mode::Block(r) => f.chain[r],
        Mode::Close => f.chain[SPAN_FIXED_RECORDS],
    };
    let ts = || f.records.iter().map(|x| x.0).collect::<Vec<_>>();
    match mode {
        Mode::Span => {
            let ds: Vec<Lanes> = f.records.iter().map(|x| x.2).collect();
            span_fold_io(&c_start, &f.c_end, &public_state(&before), &public_state(&f.imt_after), &ds, &f.objs, &f.cert_ds, span)
        }
        Mode::Block(r) => block_fold_io(&c_start, &f.chain[r + 1].0, &public_state(&before), &public_state(&f.chain[r + 1].1), &f.records[r].2, &f.objs[r], &f.cert_ds[r], &f.records[r].0, span * SPAN_FIXED_RECORDS as u64 + r as u64, span, &f.parts[r].1),
        Mode::Close if closes_epoch(span) => epoch_close_io(&c_start, &f.c_end, &ts(), span, &public_state(&before).0, &before.0, epoch_paying_count(before.1)),
        Mode::Close => span_close_io(&c_start, &f.c_end, &ts(), span),
    }
}

#[allow(clippy::too_many_lines)]
fn fold_build(start: Builder, mode: Mode, c_start: &Lanes, before: &(Lanes, u64), f: &SpanFold, span: u64, lie: Option<Lie>) -> Builder {
    let (lo, hi) = match mode {
        Mode::Block(r) => (r, r + 1),
        _ => (0, SPAN_FIXED_RECORDS),
    };
    let events = mode != Mode::Close;
    let close = !matches!(mode, Mode::Block(_));
    let (c_start, before): (Lanes, (Lanes, u64)) = match mode {
        Mode::Span => (*c_start, *before),
        Mode::Block(r) => f.chain[r],
        Mode::Close => (f.chain[SPAN_FIXED_RECORDS].0, f.chain[SPAN_FIXED_RECORDS].1),
    };
    let c_start = &c_start;
    let before = &before;
    let mut ev = f.ev.clone();
    match lie {
        Some(Lie::Win(r, j)) => ev[r][j].w = !ev[r][j].w,
        Some(Lie::Conflict(r, j)) => ev[r][j].c = !ev[r][j].c,
        Some(Lie::Dup(r, j)) => ev[r][j].d = !ev[r][j].d,
        Some(Lie::BlockConflict(r, j)) => ev[r][j].cb = !ev[r][j].cb,
        Some(Lie::Certified(r, j)) => ev[r][j].cc = !ev[r][j].cc,
        Some(Lie::Censor(r, j)) => {
            let p = j / 4;
            for x in ev[r][4 * p..4 * p + 4].iter_mut() {
                x.w = false;
            }
            ev[r][j].c = true;
        }
        Some(Lie::Rf(r, j)) => ev[r][j].rf = !ev[r][j].rf,
        Some(Lie::Refuse(r, j)) => {
            let p = j / 4;
            for x in ev[r][4 * p..4 * p + 4].iter_mut() {
                x.w = false;
                x.c = false;
                x.rf = true;
            }
        }
        Some(Lie::Unrefuse(r, j)) => {
            let p = j / 4;
            for x in ev[r][4 * p..4 * p + 4].iter_mut() {
                x.w = true;
                x.c = false;
                x.rf = false;
            }
        }
        None => {}
    }
    let seeded = EpochImt::new().count();
    let w_epoch = epoch_paying_count(before.1);
    // the statement this part proves: the one [`part_statement`] (the span double reads the same function)
    let io_v = part_statement(mode, c_start, before, f, span);
    let mut b = start;
    let io = b.public_vals(&io_v);
    let k = imt_consts(&mut b);
    let tdom = b.konst(Fa4::from_u32(T_DOMAIN));
    let hv = high_sentinel();
    let high: [Addr; RATE] = core::array::from_fn(|l| b.konst(hv[l]));
    let lv = low_sentinel();
    let low: [Addr; RATE] = core::array::from_fn(|l| b.konst(lv[l]));
    let cs = arr(&b.load(c_start));
    let ew = arr(&b.load(&epoch_lanes(span)));
    let mut root = arr(&b.load(&before.0));
    let mut n = b.load(&[Fa4::from_u64(before.1)])[0];
    let n0 = n;
    let root0 = root;

    let mut ts: Vec<[Addr; RATE]> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut lsr: Vec<[Addr; RATE]> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut digs: Vec<[Addr; RATE]> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    // ⭐ V3 WIDTH D5: a last part's siblings' subtree ios, stated after the epoch lanes (empty for every other record)
    let mut sibs_of_block: Vec<[Addr; RATE]> = Vec::new();
    let mut objd: Vec<[Addr; RATE]> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut certd: Vec<[Addr; RATE]> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut adm: Vec<([Addr; RATE], Ext)> = Vec::with_capacity(SPAN_FIXED_RECORDS * EV);
    // the index permutation's two sides: (value, selector, compact position, kind/record word)
    let mut idx_ev: Vec<([Addr; RATE], Ext, Ext, Fa4)> = Vec::with_capacity(2 * SPAN_FIXED_RECORDS * EV);
    let mut idx_cp: Vec<([Addr; RATE], Ext, u32, Fa4)> = Vec::with_capacity(2 * SPAN_FIXED_RECORDS * REC_LEAVES);
    let mut wi = lo * EV;
    for r in lo..hi {
        // ⭐ SOLSTICE V3 piece 1b: the BLOCK-LOCAL set starts empty at every block (its root and count are constants of the shape)
        let (bs0_root, bs0_n) = empty_block_set_state();
        let mut bs_root = arr(&b.load(&bs0_root));
        let mut bs_n = b.load(&[Fa4::from_u64(bs0_n)])[0];
        // the kind/record word of the index permutation is the block's place IN THIS PROGRAM (0 in a block's own program), so
        // one block program serves every position
        let rw_ = r - lo;
        if events {
        // ⭐ V2-b — the block root's io from its payments' preimages (the root proved exactly these), and each payment's
        // events at their offsets: slot 4p, 4p+1 its tags (nullifier, claim tag), 4p+2, 4p+3 its outputs
        let pws = &f.pay[r];
        let npay = pws.len();
        let mut pwa: Vec<Vec<Addr>> = Vec::with_capacity(npay);
        let mut lvl_io: Vec<[Addr; RATE]> = Vec::with_capacity(npay);
        for p in 0..npay {
            let wa = b.load(&pws[p]);
            lvl_io.push(sponge_addrs(&mut b, &wa));
            pwa.push(wa);
        }
        // ⭐ piece 3: each two-child merge absorbs its prover's payout opening (a witness, level order — `tree_ssa::merge_io`),
        // a one-child merge zero; the ledger merge the last payout
        let pays = &f.payouts[r];
        let mut k_pay = 0usize;
        // ⭐ U1h-B8c: the openings this record's merges absorb, in level order — each one's payout leaf is derived from it below
        let mut po: Vec<[Addr; RATE]> = Vec::new();
        // ⭐ V3 WIDTH D5: a part of a wider block is one of `tree_of`'s level-5 nodes, lifted there by one-child merges
        let role = record_role(f.parts[r].0, f.paths[r].is_some());
        let lift = role != 0;
        // ⭐⭐ SC9-PADS: a tied record's part io is its TIE's (`pad_tie::tie_io`): sponge(TIE_DOMAIN ‖ S ‖ sponge(its EP words) ‖ its
        // listed leaves, the fee leaf last) — no subtree walk and no opening; every payout above it absorbs zero (the top unpaid)
        let tied = f.ties[r].clone();
        if tied.is_some() != record_is_tied(npay) {
            b.mismatch.get_or_insert_with(|| "a record of a full part is tied, and only such a record".into());
        }
        let tie_leaves: Vec<[Addr; RATE]> = tied.as_ref().map(|tp| tp.leaves.iter().map(|l| arr(&b.load(l))).collect()).unwrap_or_default();
        if let Some(tp) = &tied {
            let all: Vec<Addr> = pwa.iter().flatten().copied().collect();
            let ep_d = sponge_addrs(&mut b, &all);
            let mut iow = vec![b.konst(Fa4::from_u32(crate::pad_tie::TIE_DOMAIN)), b.konst(Fa4::from_u64(npay as u64))];
            iow.extend_from_slice(&ep_d);
            for l in &tie_leaves {
                iow.extend_from_slice(l);
            }
            lvl_io = vec![sponge_addrs(&mut b, &iow)];
        }
        let up_zero = tied.is_some();
        let (mut height, mut lvl) = (0usize, 0usize);
        while !up_zero && (lvl_io.len() > 1 || (lift && !lvl_io.is_empty() && height < crate::tree_ssa::PART_HEIGHT)) {
            // ⭐ FAN4: `tree_of`'s arity at this level; a merge of c ≥ 2 absorbs its c − 1 payout openings (level order), a lift
            // one zero — `tree_ssa::merge_io_n`
            height = crate::tree_ssa::up_height(height);
            let ar = crate::tree_ssa::arity_at(lvl);
            lvl += 1;
            let mut next: Vec<[Addr; RATE]> = Vec::with_capacity(lvl_io.len().div_ceil(ar));
            for c in lvl_io.chunks(ar) {
                let mut pa: Vec<Addr> = Vec::with_capacity(RATE * crate::tree_ssa::pay_slots(c.len()));
                if c.len() >= 2 {
                    for _ in 0..c.len() - 1 {
                        k_pay += 1;
                        let la = b.load(&pays.get(k_pay - 1).copied().unwrap_or([Fa4::ZERO; RATE]));
                        po.push(arr(&la));
                        pa.extend_from_slice(&la);
                    }
                } else {
                    pa.extend_from_slice(&[ZERO; RATE]);
                }
                let w: Vec<Addr> = c.iter().flatten().chain(&pa).copied().collect();
                next.push(sponge_addrs(&mut b, &w));
            }
            lvl_io = next;
        }
        // `block_tree`'s last merge: [payments, ledger] (no root at all for an empty block). ⭐ D5: a part below the last states
        // its subtree io; the last part recombines its siblings' (stated, carried by the span proof) with its own, the ledger and
        // the payouts above (`recombine_io`)
        let sib_addrs: Vec<[Addr; RATE]> = f.parts[r].1.iter().map(|d| arr(&b.load(d))).collect();
        let root_io = match (role, lvl_io.first().copied()) {
            (_, None) => [ZERO; RATE],
            (0, Some(t)) => {
                let la = arr(&b.load(&f.ledgers[r]));
                let pa = if up_zero { [ZERO; RATE] } else { arr(&b.load(&pays.get(k_pay).copied().unwrap_or([Fa4::ZERO; RATE]))) };
                po.push(pa); // the ledger merge's opening: a whole block's last payout
                let w: Vec<Addr> = t.iter().chain(&la).chain(&pa).copied().collect();
                sponge_addrs(&mut b, &w)
            }
            (1, Some(t)) => t,
            // ⭐⭐ SC8b: the path-form last part walks `path_shape(k − 1, k)`: at a full step its sibling (one of `sib_addrs`, in order)
            // on its side and that step's payout, at a lift one zero; then the ledger merge with the last payout
            (_, Some(t)) if role & PATH_FORM != 0 => {
                let up = &f.parts[r].2;
                let k = f.parts[r].0 .1;
                let mut cur = t;
                let mut i = 0usize;
                for &(full, right) in &path_shape(k - 1, k) {
                    let w: Vec<Addr> = if full {
                        // (fewer siblings than the shape is refused before the build, `fold_span`'s check; a gap here reads zero and
                        // the root io cannot match)
                        let sb = sib_addrs.get(i).copied().unwrap_or([ZERO; RATE]);
                        let pa = if up_zero { [ZERO; RATE] } else { arr(&b.load(&up.get(i).copied().unwrap_or([Fa4::ZERO; RATE]))) };
                        i += 1;
                        if right { sb.iter().chain(&cur).chain(&pa).copied().collect() } else { cur.iter().chain(&sb).chain(&pa).copied().collect() }
                    } else {
                        cur.iter().chain(&[ZERO; RATE]).copied().collect()
                    };
                    cur = sponge_addrs(&mut b, &w);
                }
                let la = arr(&b.load(&f.ledgers[r]));
                let pa = if up_zero { [ZERO; RATE] } else { arr(&b.load(&up.get(i).copied().unwrap_or([Fa4::ZERO; RATE]))) };
                po.push(pa); // ⭐ U1h-B8c-2: the block's top (its ledger merge): the last part's last payout
                let w: Vec<Addr> = cur.iter().chain(&la).chain(&pa).copied().collect();
                sponge_addrs(&mut b, &w)
            }
            (_, Some(t)) => {
                let up = &f.parts[r].2;
                // ⭐ U1h-B8c-2: every merge between the parts is unpaid (a constant zero, `recombine_io`); the top absorbs `upper`'s last
                let mut level: Vec<[Addr; RATE]> = sib_addrs.clone();
                level.push(t);
                while level.len() > 1 {
                    let mut next: Vec<[Addr; RATE]> = Vec::with_capacity(level.len().div_ceil(crate::tree_ssa::FAN_IN));
                    for c in level.chunks(crate::tree_ssa::FAN_IN) {
                        let w: Vec<Addr> = c.iter().flatten().chain(&[ZERO; RATE]).copied().collect();
                        next.push(sponge_addrs(&mut b, &w));
                    }
                    level = next;
                }
                let la = arr(&b.load(&f.ledgers[r]));
                let pa = if up_zero { [ZERO; RATE] } else { arr(&b.load(&up.last().copied().unwrap_or([Fa4::ZERO; RATE]))) };
                po.push(pa); // ⭐ U1h-B8c-2: the block's top, as in the path form
                let w: Vec<Addr> = level[0].iter().chain(&la).chain(&pa).copied().collect();
                sponge_addrs(&mut b, &w)
            }
        };
        sibs_of_block = sib_addrs;
        // ⭐⭐ U1h-B8c — each payout this record carries, its LEAF DERIVED from the opening its merge absorbed just above:
        // `asset_note_cm(PAYOUT_SHARE, USDm, o)` = compress(value, compress(tag, o)) on the production permutation — so the leaf the
        // record holds is the opening's note and no other (a payout's value is created only by this proven derivation)
        let n_po = tied.as_ref().map_or_else(|| record_payout_count(npay, part_role(f.parts[r].0)), |tp| tp.leaves.len());
        let kl = |b: &mut Builder, v: &usdm_decider::poseidon2_compress::Digest| -> [Ext; 8] { core::array::from_fn(|l| base(b.konst(Fa4::from_u64(v[l])))) };
        let tg = usdm_decider::whir_rec_block::USDM_ASSET_TAG;
        let tconst = kl(&mut b, &usdm_decider::poseidon2_compress::lanes_of(&[tg[0], tg[1], tg[2]]));
        let zero_o: [Addr; RATE] = [ZERO; RATE];
        // CHAIN-OBJECT: each opening is the block's own payout list's (`Block::solstice_payouts`, bound through the root io the header
        // names); a leaf's value is one share, a constant of the program (U1h-B8c-2b: the top too)
        let vconst = kl(&mut b, &usdm_decider::poseidon2_compress::lanes_of(&usdm_decider::whir_rec_block::note_value_lanes(PAYOUT_SHARE)));
        let po_leaf: Vec<[Ext; 8]> = if up_zero {
            // ⭐⭐ SC9-PADS: a tied record's leaves are the listed ones (the tie made each, bound by its io above)
            tie_leaves.iter().map(|l| core::array::from_fn(|i| base(l[i]))).collect()
        } else {
            (0..n_po)
            .map(|i| {
                let oa = po.get(i).copied().unwrap_or(zero_o);
                let o: [Ext; 8] = core::array::from_fn(|l| base(oa[l]));
                let inner = crate::prod_perm_ssa::production_compress(&mut b, tconst, o);
                crate::prod_perm_ssa::production_compress(&mut b, vconst, inner)
            })
            .collect()
        };
        let (o0, o1, nfo, t1o) = crate::tree_ssa::SPEND_BIND_OFFSETS;
        let (mut pe, mut pw, mut pk, mut kc) = (Ext::ONE, Ext::ZERO, Ext::ONE, Ext::ZERO);
        let odom = b.konst(Fa4::from_u32(O_DOMAIN));
        let mut obj_words: Vec<Addr> = vec![odom];
        obj_words.extend([ZERO; RATE - 1]);
        // ⭐⭐ FIN-CERT-LIST (B1): the record's certified list, CERT_CAP entries (tag ‖ leaf) loaded as words, its digest the Block io's
        let cdom = b.konst(Fa4::from_u32(CERT_DOMAIN));
        let mut cert_words: Vec<Addr> = vec![cdom];
        cert_words.extend([ZERO; RATE - 1]);
        let list_vals: Vec<Fa4> = (0..CERT_CAP)
            .flat_map(|k| {
                let (t, l) = f.cert_lists.get(r).and_then(|v| v.get(k)).copied().unwrap_or(([Fa4::ZERO; RATE], [Fa4::ZERO; RATE]));
                t.into_iter().chain(l)
            })
            .collect();
        let la = b.load(&list_vals);
        cert_words.extend(la.iter().copied());
        let ltag = |k: usize| -> [Addr; RATE] { core::array::from_fn(|l| la[2 * RATE * k + l]) };
        let lleaf = |k: usize| -> [Addr; RATE] { core::array::from_fn(|l| la[2 * RATE * k + RATE + l]) };
        let (mut qt, mut qo) = (Ext::ZERO, Ext::ZERO);
        let fl: Vec<Fa4> = ev[r].iter().flat_map(|x| [bit(x.e), bit(x.k), bit(x.s), bit(x.w), bit(x.c), bit(x.d), bit(x.cb), bit(x.rf), bit(x.cc)]).collect();
        const _: () = assert!(FL == 9, "the flag load lays FL bits a slot");
        let fa = b.load(&fl);
        assert_winners_state_epoch(&mut b, &pwa, &fa, &ew);
        // ⭐⭐ U1h-B8c-2b — THE FUNDING BOUND (`payout_live`): payout i is laid (e = nz_i) only for a NONZERO opening — nz_i a bit
        // with (1 − nz_i)·o = 0 on every lane and nz_i = Σ_l o_l·s_l for a witness s (so nz_i = 1 needs a nonzero lane) — and is
        // LIVE (its leaf credited, w = live_i) on a monotone prefix: live_i = nz_i·alive_i, alive a bit that never turns back on.
        // With W the record's WINNING payments (Σ_p w at slot 4p: a dummy loses at its seeded tag, a double spend at its conflict,
        // both proven above), N = Σ nz and L = Σ live: (W − L)·(N − L) = 0 and W − L ranged in PAYOUT_RANGE_BITS bits, so L =
        // min(N, W) and the live set is the first L nonzero payouts — unique, so the record's leaves are the native fold's. A
        // record therefore never credits more payout value than its own winners paid in proving shares.
        // CHAIN-OBJECT: the openings are the block's own payout list's and the winners its own payments' verdicts (both bound above)
        // ⭐⭐ SC9-PADS: every listed leaf of a tied record is laid and credited (the tie priced each: a share when live, a
        // zero-value note otherwise), so no winners bound applies — and none can read the count from these bits
        let (nz_bits, live_bits): (Vec<Ext>, Vec<Ext>) = if up_zero {
            (vec![Ext::ONE; n_po], vec![Ext::ONE; n_po])
        } else {
            let wv: usize = (0..npay).filter(|&p| ev[r][4 * p].w).count();
            let ov: Vec<Lanes> = (0..n_po).map(|i| po.get(i).map_or([Fa4::ZERO; RATE], |a| core::array::from_fn(|l| b.val(a[l])))).collect();
            let live_v = payout_live(&ov, wv);
            let mut claimed_v = 0usize;
            let mut nz_bits: Vec<Ext> = Vec::with_capacity(n_po);
            let mut live_bits: Vec<Ext> = Vec::with_capacity(n_po);
            let (mut n_sum, mut l_sum) = (Ext::ZERO, Ext::ZERO);
            let mut prev_alive = Ext::ONE;
            for i in 0..n_po {
                let nz_v = opening_nonzero(&ov[i]);
                claimed_v += usize::from(nz_v);
                // s: the inverse of the first nonzero lane, every other lane zero
                let first = ov[i].iter().position(|x| *x != Fa4::ZERO);
                let s_vals: Vec<Fa4> = (0..RATE).map(|l| if Some(l) == first { ov[i][l].inverse() } else { Fa4::ZERO }).collect();
                let sa = b.load(&s_vals);
                let wit = b.load(&[bit(nz_v), bit(claimed_v <= wv)]);
                let (nz, alive) = (base(wit[0]), base(wit[1]));
                boolean(&mut b, nz);
                boolean(&mut b, alive);
                let nnz = b.sub(Ext::ONE, nz);
                let oa = po.get(i).copied().unwrap_or(zero_o);
                let mut dot = Ext::ZERO;
                for l in 0..RATE {
                    b.assert_mul_add_zero(nnz, base(oa[l]), Ext::ZERO); // nz = 0 ⇒ the opening is zero
                    dot = b.mul_add(base(oa[l]), base(sa[l]), dot);
                }
                b.assert_eq(dot, nz); // nz = 1 ⇒ some lane is nonzero (its inverse exists)
                let np = b.sub(Ext::ONE, prev_alive);
                b.assert_mul_add_zero(alive, np, Ext::ZERO); // alive_i ⇒ alive_{i−1}
                prev_alive = alive;
                let live = b.mul(nz, alive);
                debug_assert_eq!(b.ext_val(live) == Ea4::ONE, live_v[i], "the live bit is payout_live's");
                n_sum = b.add(n_sum, nz);
                l_sum = b.add(l_sum, live);
                nz_bits.push(nz);
                live_bits.push(live);
            }
            let mut w_sum = Ext::ZERO;
            for p in 0..npay {
                w_sum = b.add(w_sum, base(fa[FL * (4 * p) + 3]));
            }
            let wl = b.sub(w_sum, l_sum);
            let nl_ = b.sub(n_sum, l_sum);
            b.assert_mul_add_zero(wl, nl_, Ext::ZERO); // L = W or L = N
            let l_v = live_v.iter().filter(|x| **x).count();
            let d_v = wv.saturating_sub(l_v);
            let rbits = b.load(&(0..PAYOUT_RANGE_BITS).map(|k| bit((d_v >> k) & 1 == 1)).collect::<Vec<_>>());
            let mut rs = Ext::ZERO;
            for (k, a) in rbits.iter().enumerate() {
                let x = base(*a);
                boolean(&mut b, x);
                rs = b.mul_k_add(x, Ea4::from_u32(1 << k), rs);
            }
            b.assert_eq(rs, wl); // W − L ≥ 0: so L = N only when N ≤ W
            (nz_bits, live_bits)
        };
        let mut items_end: Vec<(Ext, Ext, Ext, Ext)> = Vec::with_capacity(EV);
        let mut prf = Ext::ZERO;
        for j in 0..EV {
            let x = &ev[r][j];
            let ta = arr(&b.load(&x.t));
            let (e, kk, s, w, c) = (base(fa[FL * j]), base(fa[FL * j + 1]), base(fa[FL * j + 2]), base(fa[FL * j + 3]), base(fa[FL * j + 4]));
            let (dd, cb, rf) = (base(fa[FL * j + 5]), base(fa[FL * j + 6]), base(fa[FL * j + 7]));
            let cc = base(fa[FL * j + 8]);
            for v in [e, kk, s, w, c, dd, cb, rf, cc] {
                boolean(&mut b, v);
            }
            // ⭐⭐ FIN-FOLD-WINDOW: the certified-away kind (`cc`) only on a payment's tag slot (the rows below: cc ⇒ e·k, cc ⇒ ¬w,
            // cb·cc = 0); WHICH slots carry it is stated by the record's certified digest (`cert_list_digest`, absorbed into the
            // block's io) and recomputed by the verifier from its own window, so a cc on an honest winner, or none on a
            // certified loser, is a different io and refused
            if cert_slot_of(j).is_none() {
                b.assert_eq(cc, Ext::ZERO);
            }
            // ⛔ A-F125: a refused object (`rf`) — one verdict an item, and never a winner. ⛔⛔ A-F173-ONE-VERDICT: a refused PAYMENT
            // too (the fold step's own-door refusal, `BlockItems::refused_pay`): never on a payout slot (its verdict is the funding
            // bound's), and only on a real event (`rf ⇒ e`). RED before: `rf` was forced 0 below OBJ_AT, so a record holding a
            // payment the node refused had no proof, and the node's record credited it instead.
            if (PAYOUT_AT..OBJ_AT).contains(&j) {
                b.assert_eq(rf, Ext::ZERO);
            }
            let rf_ne = b.sub(Ext::ONE, e);
            b.assert_mul_add_zero(rf, rf_ne, Ext::ZERO); // rf ⇒ e
            let drf = b.sub(rf, prf);
            b.assert_mul_add_zero(s, drf, Ext::ZERO); // s ⇒ rf = rf_prev
            b.assert_mul_add_zero(rf, w, Ext::ZERO); // rf ⇒ ¬w
            prf = rf;
            let _ = pe; // (the payment region's e is pinned below; the object region's is bound by the objects digest)
            let ns_e = b.sub(Ext::ONE, e);
            b.assert_mul_add_zero(s, ns_e, Ext::ZERO); // s ⇒ e
            if j == 0 {
                b.assert_eq(s, Ext::ZERO);
            }
            let dw = b.sub(w, pw);
            b.assert_mul_add_zero(s, dw, Ext::ZERO); // s ⇒ w = w_prev
            let npk = b.sub(Ext::ONE, pk);
            let m = b.mul(s, npk);
            b.assert_mul_add_zero(m, kk, Ext::ZERO); // inside an item, no tag after an output
            let ek = b.mul(e, kk);
            let nw = b.sub(Ext::ONE, w);
            let lose_tag = b.mul(ek, nw);
            let nl = b.sub(Ext::ONE, lose_tag);
            b.assert_mul_add_zero(c, nl, Ext::ZERO); // c ⇒ a losing item's real tag
            let a = b.mul(ek, w); // admitted
            // ⭐ SOLSTICE V3 piece 1b: d (an earlier occurrence in the block) only on a tag; cb (the conflict is in the BLOCK set)
            // implies c and d; a winner's tag is no earlier occurrence (a·d = 0)
            let nek = b.sub(Ext::ONE, ek);
            b.assert_mul_add_zero(dd, nek, Ext::ZERO);
            let nc = b.sub(Ext::ONE, c);
            b.assert_mul_add_zero(cb, nc, Ext::ZERO);
            let nd = b.sub(Ext::ONE, dd);
            b.assert_mul_add_zero(cb, nd, Ext::ZERO);
            // ⭐⭐ FIN-CERT-LIST (B2): `listed` — the tag is an entry of the record's list; `own` — and the payment's own first output is
            // that entry's leaf (it IS the certified payment). Both computed (is-zero gadgets), only on a payment's tag slot.
            let (listed, own) = if cert_slot_of(j).is_some() && j < 4 * npay {
                let o0a: [Addr; RATE] = core::array::from_fn(|l| pwa[j / 4][o0 + l]);
                let (mut listed, mut own) = (Ext::ZERO, Ext::ZERO);
                for kq in 0..CERT_CAP {
                    let m = eq_lanes(&mut b, &ta, &ltag(kq));
                    let eo = eq_lanes(&mut b, &o0a, &lleaf(kq));
                    listed = b.add(listed, m);
                    let me = b.mul(m, eo);
                    own = b.add(own, me);
                }
                (listed, own)
            } else {
                (Ext::ZERO, Ext::ZERO)
            };
            let cc_calc = b.mul(ek, listed);
            b.assert_eq(cc, cc_calc); // cc is the list's, never a free flag
            let own_e = b.mul(ek, own);
            let away = b.sub(cc, own_e); // listed and NOT the certified payment: certified away
            // (B4/B5) a winner's tag is no earlier occurrence in the block — unless it is its OWN certified tag
            let ad = b.mul(a, dd);
            let n_own = b.sub(Ext::ONE, own_e);
            b.assert_mul_add_zero(ad, n_own, Ext::ZERO);
            // (B3) a certified-away item loses
            b.assert_mul_add_zero(away, w, Ext::ZERO);
            b.assert_mul_add_zero(cb, away, Ext::ZERO); // one kind a slot
            // (B4) ⛔ the certified kind (no membership names it) only for a certified-AWAY tag: the certified payment itself loses
            // only by a proven tree or block conflict
            let ca = b.mul(c, away);
            let c_tb = b.sub(c, cb);
            let c_tree = b.sub(c_tb, ca); // the conflict named in the EPOCH tree
            // the item's conflict count, reset at each new item
            kc = b.mul_add(s, kc, c);
            items_end.push((e, w, kc, rf));
            // the slot is the payments' own: a payment's four events at fixed slots, every later slot unused
            let (fe, fk, fs) = if j < 4 * npay { (true, j % 4 < 2, j % 4 != 0) } else { (false, false, false) };
            if j >= OBJ_AT {
                // ⭐ V2-g: the object region — its values and flags (⛔ A-F125: `k` too, an object's outputs are its credited
                // notes' leaves) are bound by the objects digest; the item rules above hold here as in the payments' region
                obj_words.extend(ta);
                let s2 = b.add(s, s);
                let es = b.add(e, s2);
                let k2 = b.add(kk, kk);
                let k4 = b.add(k2, k2);
                let fw = b.add(es, k4);
                obj_words.push(fw.0[0]);
                obj_words.extend([ZERO; RATE - 1]);
            } else if j >= PAYOUT_AT {
                // ⭐ U1h-B8c: the payout region — slot i holds payout i's derived leaf (an item of one output, no tag) when its opening
                // is nonzero (⭐ U1h-B8c-2b: e = nz_i), its verdict the funding bound's (w = live_i); the rest empty
                let i = j - PAYOUT_AT;
                if i < po_leaf.len() {
                    b.assert_eq(e, nz_bits[i]);
                    b.assert_eq(w, live_bits[i]);
                    b.assert_eq(kk, Ext::ZERO);
                    b.assert_eq(s, Ext::ZERO);
                    for l in 0..RATE {
                        let d = b.sub(base(ta[l]), po_leaf[i][l]);
                        b.assert_mul_add_zero(e, d, Ext::ZERO); // laid ⇒ the opening's note
                    }
                } else {
                    b.assert_eq(e, Ext::ZERO);
                }
            } else {
                b.assert_eq(e, if fe { Ext::ONE } else { Ext::ZERO });
            }
            if fe {
                b.assert_eq(kk, if fk { Ext::ONE } else { Ext::ZERO });
                b.assert_eq(s, if fs { Ext::ONE } else { Ext::ZERO });
                let at = [nfo, t1o, o0, o1][j % 4];
                for l in 0..RATE {
                    b.assert_eq(base(ta[l]), base(pwa[j / 4][at + l]));
                }
            }
            let nk = b.sub(Ext::ONE, kk);
            let eo = b.mul(e, nk);
            let o = b.mul(eo, w); // a winner's output
            // the index permutation's event side: an admitted tag at compact position qt, a credited output at qo
            idx_ev.push((ta, a, qt, Fa4::from_u32((1024 * rw_) as u32)));
            idx_ev.push((ta, o, qo, Fa4::from_u32((1024 * rw_ + 512) as u32)));
            qt = b.add(qt, a);
            qo = b.add(qo, o);
            // the epoch tree: insert (a ? t : filler), member (c ? t : low)
            let fv = filler(span, r * EV + j);
            let fa_ = arr(&b.load(&fv));
            let vin: [Addr; RATE] = core::array::from_fn(|l| {
                let d = b.sub(base(ta[l]), base(fa_[l]));
                b.mul_add(a, d, base(fa_[l])).0[0]
            });
            let (r2, n2) = emit_insert(&mut b, k, root, n, &vin, &f.ins[wi]);
            root = core::array::from_fn(|l| {
                let d = b.sub(base(r2[l]), base(root[l]));
                b.mul_add(a, d, base(root[l])).0[0]
            });
            n = {
                let d = b.sub(base(n2), base(n));
                b.mul_add(a, d, base(n)).0[0]
            };
            let vm: [Addr; RATE] = core::array::from_fn(|l| {
                let d = b.sub(base(ta[l]), base(low[l]));
                b.mul_add(c_tree, d, base(low[l])).0[0]
            });
            emit_member(&mut b, k, root, &vm, &f.mem[wi]);
            // ⭐ SOLSTICE V3 piece 1b — THE BLOCK-LOCAL SET: insert (e·k·(1 − d) ? t : filler), stepping only on a fresh tag; member
            // (d ? t : low). So a tag's earlier occurrence is PROVEN (d), a fresh tag PROVEN fresh (its insert needs an absence),
            // and a loser's block conflict (cb ⇒ d) is a member — the second conflict kind the epoch tree cannot show.
            let fresh = b.mul(ek, nd);
            let vinb: [Addr; RATE] = core::array::from_fn(|l| {
                let d = b.sub(base(ta[l]), base(fa_[l]));
                b.mul_add(fresh, d, base(fa_[l])).0[0]
            });
            let (br2, bn2) = emit_insert(&mut b, k, bs_root, bs_n, &vinb, &f.bins[wi]);
            bs_root = core::array::from_fn(|l| {
                let d = b.sub(base(br2[l]), base(bs_root[l]));
                b.mul_add(fresh, d, base(bs_root[l])).0[0]
            });
            bs_n = {
                let d = b.sub(base(bn2), base(bs_n));
                b.mul_add(fresh, d, base(bs_n)).0[0]
            };
            let vmb: [Addr; RATE] = core::array::from_fn(|l| {
                let d = b.sub(base(ta[l]), base(low[l]));
                b.mul_add(dd, d, base(low[l])).0[0]
            });
            emit_member(&mut b, k, bs_root, &vmb, &f.bmem[wi]);
            wi += 1;
            pe = e;
            pw = w;
            pk = kk;
        }
        // at each item's last slot (the next slot does not continue it), its conflicts and its refusal number 1 − w
        for j in 0..EV {
            // ⭐ U1h-B8c-2b: a payout's verdict is the funding bound's (bound at its slot above), never a conflict's
            if (PAYOUT_AT..OBJ_AT).contains(&j) {
                continue;
            }
            let (e, w, kc, rf) = items_end[j];
            let next_s = if j + 1 < EV { base(fa[FL * (j + 1) + 2]) } else { Ext::ZERO };
            let ns = b.sub(Ext::ONE, next_s);
            let end = b.mul(e, ns);
            let nw = b.sub(Ext::ONE, w);
            // conflicts + refused = 1 − w: a winner names none and is not refused, a loser names one conflict or was refused
            let kr = b.add(kc, rf);
            let diff = b.sub(kr, nw);
            b.assert_mul_add_zero(end, diff, Ext::ZERO);
        }
        digs.push(root_io);
        objd.push(sponge_addrs(&mut b, &obj_words)); // ⭐ V2-g: the block's objects digest
        certd.push(sponge_addrs(&mut b, &cert_words)); // ⭐⭐ FIN-FOLD-WINDOW: the record's certified tag slots
        }
        // the compact record: its tags (real first; T = the sponge state after the count and exactly the real ones, V1-a's
        // selection, so T is `tags_digest`) and its leaves (real first, a filler forced at every other position, so L is
        // `leaves_root`)
        let (ct, cl) = &f.compact[r];
        let ct_vals: Vec<Fa4> = (0..BLOCK_TAGS).flat_map(|j| if j < ct.len() { ct[j] } else { filler_tag((1 << 41) + j as u64) }).collect();
        let cta = b.load(&ct_vals);
        let bta = b.load(&(0..BLOCK_TAGS).map(|j| bit(j < ct.len())).collect::<Vec<_>>());
        let mut count = Ext::ZERO;
        for j in 0..BLOCK_TAGS {
            let x = base(bta[j]);
            boolean(&mut b, x);
            if j > 0 {
                let prev_off = b.sub(Ext::ONE, base(bta[j - 1]));
                b.assert_mul_add_zero(x, prev_off, Ext::ZERO);
            }
            count = b.add(count, x);
            if events {
                idx_cp.push((arr(&cta[j * RATE..(j + 1) * RATE]), x, j as u32, Fa4::from_u32((1024 * rw_) as u32)));
            }
            if close {
                adm.push((arr(&cta[j * RATE..(j + 1) * RATE]), x)); // ⭐ V2-c: S is the sort of the compact tags T commits
            }
        }
        let mut block0 = [ZERO; 16];
        block0[0] = count.0[0];
        block0[1] = tdom;
        let mut st = b.perm(block0);
        let mut states: Vec<[Addr; RATE]> = vec![arr(&st)];
        for j in 0..BLOCK_TAGS {
            let mut inp = st;
            inp[..RATE].copy_from_slice(&cta[j * RATE..(j + 1) * RATE]);
            st = b.perm(inp);
            states.push(arr(&st));
        }
        let mut tsel = [Ext::ZERO; RATE];
        for (kx, stx) in states.iter().enumerate() {
            let sel = if kx == 0 {
                b.sub(Ext::ONE, base(bta[0]))
            } else if kx == BLOCK_TAGS {
                base(bta[BLOCK_TAGS - 1])
            } else {
                b.sub(base(bta[kx - 1]), base(bta[kx]))
            };
            for l in 0..RATE {
                tsel[l] = b.mul_add(sel, base(stx[l]), tsel[l]);
            }
        }
        ts.push(core::array::from_fn(|l| tsel[l].0[0]));
        if !events {
            continue;
        }
        let cl_vals: Vec<Fa4> = (0..REC_LEAVES).flat_map(|j| if j < cl.len() { cl[j] } else { filler_tag((1 << 40) + j as u64) }).collect();
        let cla = b.load(&cl_vals);
        let bla = b.load(&(0..REC_LEAVES).map(|j| bit(j < cl.len())).collect::<Vec<_>>());
        let mut lvl: Vec<[Addr; RATE]> = Vec::with_capacity(REC_LEAVES);
        for j in 0..REC_LEAVES {
            let x = base(bla[j]);
            boolean(&mut b, x);
            if j > 0 {
                let prev_off = b.sub(Ext::ONE, base(bla[j - 1]));
                b.assert_mul_add_zero(x, prev_off, Ext::ZERO);
            }
            let fv = filler_tag((1 << 40) + j as u64);
            let nx = b.sub(Ext::ONE, x);
            let leaf = arr(&cla[j * RATE..(j + 1) * RATE]);
            for l in 0..RATE {
                let fk = b.konst(fv[l]);
                let dd = b.sub(base(leaf[l]), base(fk));
                b.assert_mul_add_zero(nx, dd, Ext::ZERO); // not real ⇒ the filler
            }
            lvl.push(leaf);
            idx_cp.push((leaf, x, j as u32, Fa4::from_u32((1024 * rw_ + 512) as u32)));
        }
        while lvl.len() > 1 {
            lvl = lvl.chunks_exact(2).map(|p| compress(&mut b, p[0], p[1])).collect();
        }
        lsr.push(lvl[0]);
    }

    // S: the sorted tree over the admitted tags (V1-a's order; a padding flag h, monotone, forces the high sentinel)
    let mut s_root = [ZERO; RATE];
    let mut leaves: Vec<[Addr; RATE]> = Vec::new();
    let mut hs: Vec<Addr> = Vec::new();
    if close {
    let sl = b.load(&f.sorted.iter().flat_map(|x| x.iter().copied()).collect::<Vec<_>>());
    leaves = (0..CAP).map(|p| arr(&sl[p * RATE..(p + 1) * RATE])).collect();
    hs = b.load(&(0..=SPAN_TAGS_MAX).map(|p| bit(p > f.n_admitted)).collect::<Vec<_>>());
    for l in 0..RATE {
        b.assert_eq(base(leaves[0][l]), Ext::ZERO);
        for leaf in &leaves[SPAN_TAGS_MAX + 1..CAP] {
            b.assert_eq(base(leaf[l]), base(high[l]));
        }
    }
    let mut ph = Ext::ZERO;
    for p in 1..=SPAN_TAGS_MAX {
        let h = base(hs[p]);
        boolean(&mut b, h);
        let nph = b.sub(Ext::ONE, h);
        b.assert_mul_add_zero(ph, nph, Ext::ZERO); // h monotone
        for l in 0..RATE {
            let d = b.sub(base(leaves[p][l]), base(high[l]));
            b.assert_mul_add_zero(h, d, Ext::ZERO); // h ⇒ the high sentinel
        }
        ph = h;
    }
    let mut prev = limbs(&mut b, &leaves[0], k.k24);
    for p in 1..=SPAN_TAGS_MAX + 1 {
        let cur = limbs(&mut b, &leaves[p], k.k24);
        assert_le(&mut b, &prev, &cur);
        prev = cur;
    }
    let mut level = leaves.clone();
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|p| compress(&mut b, p[0], p[1])).collect();
    }
    s_root = level[0];
    }
    let mut chal = Chal::new();
    chal.observe_all(&mut b, &cs);
    for x in ts.iter().chain(&lsr).chain(&digs) {
        chal.observe_all(&mut b, x);
    }
    if close {
        chal.observe_all(&mut b, &s_root);
    }
    let gamma = chal.sample_ext(&mut b);
    let rho = chal.sample_ext(&mut b);
    if close {
    let mut lhs = Ext::ONE;
    for (t, a) in &adm {
        let ft = fingerprint(&mut b, t, gamma);
        let fac = b.sub(rho, ft);
        let d = b.sub(fac, Ext::ONE);
        let x = b.mul_add(*a, d, Ext::ONE); // a ? ρ − f(t) : 1
        lhs = b.mul(lhs, x);
    }
    let mut rhs = Ext::ONE;
    for p in 1..=SPAN_TAGS_MAX {
        let fl = fingerprint(&mut b, &leaves[p], gamma);
        let fac = b.sub(rho, fl);
        let nh = b.sub(Ext::ONE, base(hs[p]));
        let d = b.sub(fac, Ext::ONE);
        let x = b.mul_add(nh, d, Ext::ONE); // a real sorted value ? ρ − f : 1
        rhs = b.mul(rhs, x);
    }
    b.assert_eq(lhs, rhs);
    }
    // the INDEX permutation: every admitted tag at its compact position qt and every credited output at qo are exactly the
    // compact record's real slots, position for position (so T and L are today's functions of the winners, in item order).
    // g = f(t)·γ + (position + kind/record word); a selector off is the factor 1.
    if events {
    let mut ilhs = Ext::ONE;
    for (t, sel, q, word) in &idx_ev {
        let ft = fingerprint(&mut b, t, gamma);
        let wk = b.konst(*word);
        let qw = b.add(*q, base(wk));
        let g = b.mul_add(ft, gamma, qw);
        let fac = b.sub(rho, g);
        let dd = b.sub(fac, Ext::ONE);
        let x = b.mul_add(*sel, dd, Ext::ONE);
        ilhs = b.mul(ilhs, x);
    }
    let mut irhs = Ext::ONE;
    for (t, sel, q, word) in &idx_cp {
        let ft = fingerprint(&mut b, t, gamma);
        let wk = b.konst(*word + Fa4::from_u32(*q));
        let g = b.mul_add(ft, gamma, base(wk));
        let fac = b.sub(rho, g);
        let dd = b.sub(fac, Ext::ONE);
        let x = b.mul_add(*sel, dd, Ext::ONE);
        irhs = b.mul(irhs, x);
    }
    b.assert_eq(ilhs, irhs);
    }

    // the chain and the statement
    let mut cur = cs;
    let mut aux: Vec<Addr> = Vec::with_capacity(SPAN_FIXED_RECORDS * RATE);
    if events {
        for (i, r) in (lo..hi).enumerate() {
            let xa = b.load(&end_aux(span * SPAN_FIXED_RECORDS as u64 + r as u64));
            aux.extend(&xa);
            let words: Vec<Addr> = cur.iter().chain(&lsr[i]).chain(&ts[i]).chain(&xa).copied().collect();
            cur = sponge_addrs(&mut b, &words);
        }
    }
    let ya = b.load(&span_aux(span));
    if close {
        let words: Vec<Addr> = cur.iter().chain(&s_root).chain(&ya).copied().collect();
        cur = sponge_addrs(&mut b, &words);
    }
    // ⭐⭐ SC9b: the tree states in their public form, `H(I ‖ n)` and a zero word (`public_state`)
    let zero_w = b.konst(Fa4::ZERO);
    let d_before = {
        let mut w: Vec<Addr> = root0.to_vec();
        w.push(n0);
        sponge_addrs(&mut b, &w)
    };
    let d_after = {
        let mut w: Vec<Addr> = root.to_vec();
        w.push(n);
        sponge_addrs(&mut b, &w)
    };
    if let Mode::Block(_) = mode {
        let mut words: Vec<Addr> = cs.iter().chain(&cur).chain(&d_before).copied().collect();
        words.push(zero_w);
        words.extend(d_after);
        words.push(zero_w);
        words.extend(digs[0]);
        words.extend(objd[0]);
        words.extend(certd[0]); // FIN-FOLD-WINDOW-BIND: `block_fold_io`'s word after the objects digest
        words.extend(ts[0]);
        words.extend(&aux);
        words.extend(ew);
        for sd in &sibs_of_block {
            words.extend(sd);
        }
        let d = sponge_addrs(&mut b, &words);
        for l in 0..RATE {
            b.assert_eq(base(d[l]), base(io[l]));
        }
        return b;
    }
    if mode == Mode::Close {
        let mut words: Vec<Addr> = cs.iter().chain(&cur).copied().collect();
        for t in &ts {
            words.extend(t);
        }
        words.extend(&ya);
        // ⭐⭐ SC9b: an epoch's close states its end state in public form, the root it opens to and the paying count
        // `w = (n − seeded) / 8`, proven: `8·w + seeded − n = 0`
        if closes_epoch(span) {
            words.extend(d_before);
            words.extend(root0);
            let wv = b.load(&[Fa4::from_u64(w_epoch)])[0];
            // ⛔ EPOCH-PAYING-COUNT: under the pads the stated count is 0 by rule (`epoch_paying_count`)
            if PADS_TIED {
                let zero = b.konst(Fa4::ZERO);
                b.assert_eq(base(wv), base(zero));
            } else {
                let eight = b.konst(Fa4::from_u64(EPOCH_TAGS_A_PAYMENT));
                let seed_k = b.konst(Fa4::from_u64(seeded));
                let lhs = b.mul_add(base(wv), base(eight), base(seed_k));
                b.assert_eq(lhs, base(n0));
            }
            words.push(wv);
        }
        let d = sponge_addrs(&mut b, &words);
        for l in 0..RATE {
            b.assert_eq(base(d[l]), base(io[l]));
        }
        return b;
    }
    let mut words: Vec<Addr> = cs.iter().chain(&cur).chain(&d_before).copied().collect();
    words.push(zero_w);
    words.extend(d_after);
    words.push(zero_w);
    for d in &digs {
        words.extend(d);
    }
    for o in &objd {
        words.extend(o);
    }
    for c in &certd {
        words.extend(c);
    }
    words.extend(&ya);
    words.extend(ew);
    words.extend(&aux);
    let d = sponge_addrs(&mut b, &words);
    for l in 0..RATE {
        b.assert_eq(base(d[l]), base(io[l]));
    }
    b
}

/// ⭐ SOLSTICE V3 piece 1b — the BLOCK-LOCAL set's empty state (root, count): an empty epoch tree's, built once a process (2^19
/// compressions) — a constant of the shape every block's fold starts from.
fn empty_block_set_state() -> (Lanes, u64) {
    static S: std::sync::OnceLock<(Lanes, u64)> = std::sync::OnceLock::new();
    *S.get_or_init(|| {
        let e = EpochImt::unseeded(); // ⛔ A-F192: the one start the native fold builds (`fold_span_why`)
        (e.root(), e.count())
    })
}

/// The statement-only fold (zeros of the program's shape): the program a verifier lays is a function of the shape alone.
fn blank_fold() -> SpanFold {
    blank_fold_n(PAY)
}

/// [`blank_fold`] with `n` payments a block.
fn blank_fold_n(n: usize) -> SpanFold {
    let z = [Fa4::ZERO; RATE];
    let iw = InsertWitness {
        low_index: 0,
        low: crate::epoch_imt::ImtLeaf { value: z, next_value: z, next_index: 0 },
        low_path: vec![z; crate::epoch_imt::IMT_DEPTH],
        new_path: vec![z; crate::epoch_imt::IMT_DEPTH],
    };
    let mw = MemberWitness { index: 0, leaf: iw.low, path: vec![z; crate::epoch_imt::IMT_DEPTH] };
    SpanFold {
        c_end: z,
        imt_after: (z, 0),
        s_root: z,
        records: vec![(z, z, z); SPAN_FIXED_RECORDS],
        losers: vec![vec![]; SPAN_FIXED_RECORDS],
        ev: vec![vec![Ev::default(); EV]; SPAN_FIXED_RECORDS],
        ins: vec![iw.clone(); SPAN_FIXED_RECORDS * EV],
        mem: vec![mw.clone(); SPAN_FIXED_RECORDS * EV],
        bins: vec![iw; SPAN_FIXED_RECORDS * EV],
        bmem: vec![mw; SPAN_FIXED_RECORDS * EV],
        sorted: vec![z; CAP],
        n_admitted: 0,
        compact: vec![(vec![], vec![]); SPAN_FIXED_RECORDS],
        pay: vec![vec![vec![Fa4::ZERO; crate::tree_ssa::canon_leaf_len().unwrap_or(0)]; n]; SPAN_FIXED_RECORDS],
        chain: vec![(z, (z, 0)); SPAN_FIXED_RECORDS + 1],
        objs: vec![z; SPAN_FIXED_RECORDS],
        cert_ds: vec![cert_none_digest(); SPAN_FIXED_RECORDS],
        cert_lists: vec![Vec::new(); SPAN_FIXED_RECORDS],
        ledgers: vec![z; SPAN_FIXED_RECORDS],
        payouts: vec![vec![z; n]; SPAN_FIXED_RECORDS],
        parts: vec![((0, 1), Vec::new(), Vec::new()); SPAN_FIXED_RECORDS],
        paths: vec![None; SPAN_FIXED_RECORDS],
        ties: vec![record_is_tied(n).then(|| TiedPart { leaves: vec![z; tied_leaf_count()] }); SPAN_FIXED_RECORDS],
    }
}

/// [`blank_fold_n`] for a record of role `role` ([`part_role`]): its part, and a last part's k − 1 siblings and k upper payouts.
fn blank_fold_role(n: usize, role: usize) -> SpanFold {
    let z = [Fa4::ZERO; RATE];
    let mut f = blank_fold_n(n);
    // ⭐ SC8b: a path-form last part's blank names its path's full-step siblings and payouts, and carries a path
    if role & PATH_FORM != 0 {
        let k = role & !PATH_FORM;
        let full = path_shape(k - 1, k).iter().filter(|s| s.0).count();
        f.parts = vec![((k - 1, k), vec![z; full], vec![z; full + 1]); SPAN_FIXED_RECORDS];
        f.paths = vec![Some(SpanPath { sibs: vec![[0; RATE]; full], pays: vec![[0; RATE]; full], top: [0; RATE] }); SPAN_FIXED_RECORDS];
        return f;
    }
    let part = match role {
        0 => ((0, 1), Vec::new(), Vec::new()),
        1 => ((0, 2), Vec::new(), Vec::new()),
        k => ((k - 1, k), vec![z; k - 1], vec![z; k]),
    };
    f.parts = vec![part; SPAN_FIXED_RECORDS];
    f
}

/// The span fold's laid program, once a process (a function of the shape alone).
fn program() -> Option<&'static crate::ssa::Program> {
    static P: std::sync::OnceLock<Option<crate::ssa::Program>> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let z = [Fa4::ZERO; RATE];
        let b = span_fold_builder(&z, &(z, 0), &blank_fold(), 0, None);
        crate::ssa::lay(&b).ok().map(|(_, p)| p.without_dense()) // ⭐ PHONE-RAM: rows only
    })
    .as_ref()
}

/// ⭐ V1-b — PROVE a span's fold: the proof bytes, or `None` when the honest program fails a constraint (a fold that does not
/// hold has no proof).
pub fn prove_span_fold(c_start: &Lanes, before: &(Lanes, u64), f: &SpanFold, span: u64) -> Option<Vec<u8>> {
    let b = span_fold_builder(c_start, before, f, span, None);
    if b.mismatch.is_some() {
        return None;
    }
    let (rows, prog) = crate::ssa::lay(&b).ok()?;
    let cols = crate::ssa::execute(&b, &rows, &prog).ok()?;
    crate::ssa_door::prove(&prog, cols)
}

/// ⭐ V1-b — VERIFY a span's fold against the values a node holds (`C_start`, the tree before), the values the proof moves it
/// to (`C_end`, the tree after) and the sixteen blocks' committed event digests. §9.6: (1) PoW is each block's own; (2) the
/// proof by `ssa_door::verify` over the program laid from the shape alone, its statement set from the node's own values;
/// (3) no value is created here — the fold admits outputs only of winners, and conservation is each payment's own proof in its
/// block's root; (4) a replay is refused by the epoch tree (an insert needs an absence); (5) the work is one verification,
/// a constant; (6) parity with the fold every node ran (`decide_at_fold`): the same first-wins rule, as constraints;
/// (7) nothing grows with the bonded set; (8) AI resistance (a).
#[must_use]
pub fn verify_span_fold(c_start: &Lanes, c_end: &Lanes, before: &(Lanes, u64), after: &(Lanes, u64), ds: &[Lanes], objs: &[Lanes], certs: &[Lanes], span: u64, proof: &[u8]) -> bool {
    if ds.len() != SPAN_FIXED_RECORDS {
        return false;
    }
    let Some(prog) = program() else { return false };
    if objs.len() != SPAN_FIXED_RECORDS || certs.len() != SPAN_FIXED_RECORDS {
        return false;
    }
    let io = span_fold_io(c_start, c_end, before, after, ds, objs, certs, span);
    if prog.statement.len() != RATE {
        return false;
    }
    crate::ssa_door::verify(proof, &crate::tree_ssa::stated_view(prog, &io))
}

/// The laid program of a part — a block's fold over `2^k` payments (one program for every block of that count), or the close —
/// once a process, its kind registered with the tree's merges.
/// ⭐ SPAN-VERIFY-DOUBLE (lane speed5-tests, 2026-12-09) — the ONE check that a span part's shape has a program (`n` payments in role
/// `role`, or a close): what [`span_leaves`] asks of every record before it names the part's kind. The real verifier lays the
/// program ([`part_program`], registered for `verify_node_io_at`). Under the simulator's double nothing reads the program (the
/// double's `verify_node_io_at` compares the marker, `merged_kind_io` registers no merge), so it keeps only the refusal a program
/// adds before any laying — a part of more than PAY payments — exactly as the prover's double does in `prove_span_uncached`.
/// MEASURED why (ui-live-add-btc on 95b6e5008): the sampled hottest path was `step_window < lay_min_placed < part_program <
/// verify_span`, one fold step held 20.6 s laying part shapes on the fold thread, and the test ran out of wall at 600 s.
/// Held to the real path by `tests::span_verify_double_refuses_the_shapes_the_real_check_refuses`.
fn part_shape_holds(mode: Mode, n: usize, role: usize) -> bool {
    if crate::tree_ssa::sim_double_armed() {
        return mode == Mode::Close || n <= PAY;
    }
    part_program(mode, n, role).is_some()
}

fn part_program(mode: Mode, n: usize, role: usize) -> Option<std::sync::Arc<crate::ssa::Program>> {
    static P: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<(bool, usize, usize), Option<std::sync::Arc<crate::ssa::Program>>>>> =
        std::sync::OnceLock::new();
    let close = mode == Mode::Close;
    // ⭐⭐ SC9b: a close's `n` is 1 for an epoch's close (its own program and kind, `epoch_close_io`), 0 for any other span's
    let key = (close, if close { usize::from(n == 1) } else { n }, if close { 0 } else { role });
    if !close && n > PAY {
        return None;
    }
    let map = P.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let close_kind = if key.1 == 1 { crate::tree_ssa::Kind::SpanCloseEpoch } else { crate::tree_ssa::Kind::SpanClose };
    let (m, kind) = if close { (Mode::Close, close_kind) } else { (Mode::Block(0), part_kind(n, role)) };
    if let Some(p) = map.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key) {
        // ⭐ U1e-f: the tree's cache may have trimmed it since (this memo is bounded by the part shapes: n ≤ PAY, its roles)
        if let Some(pp) = p {
            if crate::tree_ssa::cached(&kind).is_none() {
                crate::tree_ssa::register_kind(&kind, (**pp).clone());
            }
        }
        return p.clone();
    }
    let z = [Fa4::ZERO; RATE];
    let es = crate::span_chain::EPOCH_FIXED_SPANS as u64;
    let (blank, blank_span) = if close { (blank_fold_role(0, 0), if key.1 == 1 { es - 1 } else { 0 }) } else { (blank_fold_role(key.1, key.2), 0) };
    let b = fold_builder(m, &z, &(z, 0), &blank, blank_span, None);
    let p = crate::ssa::lay(&b).ok().map(|(_, p)| {
        // ⭐ PHONE-RAM: the memo and the tree's cache share one row table; neither keeps dense columns
        let p = p.without_dense();
        crate::tree_ssa::register_kind(&kind, p.clone());
        std::sync::Arc::new(p)
    });
    map.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(key, p.clone());
    p
}

/// ⭐ U1e-d — register the programs of a record's fold over `n` payments in role `role` and of the close (what [`span_leaves`]
/// registers before it names their kinds), so a verifier can name a span root's kind from its headers alone. `false` when either
/// does not lay.
#[must_use]
pub fn register_parts(n: usize, role: usize) -> bool {
    part_program(Mode::Block(0), n, role).is_some() && part_program(Mode::Close, 0, 0).is_some() && part_program(Mode::Close, 1, 0).is_some()
}

/// ⭐ SC8b — one record's part path as a span proof carries it: the sibling ios at the full steps of `path_shape(j, k)`, in order, those
/// steps' payouts, and the ledger merge's payout (eight u32 lanes each).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SpanPath {
    pub sibs: Vec<[u32; RATE]>,
    pub pays: Vec<[u32; RATE]>,
    pub top: [u32; RATE],
}

/// ⭐ V2-c — ONE SPAN'S PROOF: the statement values a node does not hold (the chain of `(C, I, n)` through the span's blocks and
/// each record's `T`), the span's end, and ONE merge-tree proof over the span's 16 block roots, its 16 block folds and its close
/// (leaves in the order root_0, fold_0, …, root_15, fold_15, close; an empty block has its fold and no root). SCALE: 17 × 72 + 16 × 32 + 32 bytes of values and one
/// merge root, whatever the span's payments.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SpanProof {
    pub span: u64,
    pub chain: Vec<([u32; RATE], ([u32; RATE], u64))>,
    pub ts: Vec<[u32; RATE]>,
    pub c_end: [u32; RATE],
    pub root: Vec<u8>,
    /// ⭐ V3 WIDTH D5 — per record, the subtree io a part below its block's last states (zero for every other record): the
    /// value both that part's statement and its block's last part's statement name, so the two must agree.
    #[serde(default)]
    pub parts: Vec<[u32; RATE]>,
    /// ⭐ SOLSTICE SC5 — the shard chain this span is of (0 at one shard). Bound by the proof's own `c_start`: a node checks it
    /// against THAT shard's held end, so a proof relabelled to another shard is refused there.
    #[serde(default)]
    pub shard: u32,
    /// ⭐ SOLSTICE SC6 (1) (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC6/SC7") — per record, its LEAF ROOT `L_r` (the winners'
    /// outputs, `span_chain::leaves_root`), and the span's SORTED ROOT `S`: checked by [`verify_span`] as the proven chain's own
    /// steps (`record_step_of(c_r, L_r, T_r, index)` from the held start, `span_step_of(c_16, S, span)` to the proven end), so a
    /// node that holds no body of this shard learns them trustlessly — the inputs of the COMBINED span every carrier follows.
    /// SCALE: 16 × 32 + 32 B a span proof, constant.
    #[serde(default)]
    pub ls: Vec<[u32; RATE]>,
    #[serde(default)]
    pub s_root: [u32; RATE],
    /// ⭐⭐ SOLSTICE SC8b (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC8b part 3") — per record of a wide block, its part's
    /// RECOMBINATION PATH (`span_fold_ssa::part_path`): the sibling ios at its full steps, those steps' payouts and the ledger merge's
    /// payout (`SpanPath`; the sides are public, `path_shape(j, k)`). A record below the last is tied by the verifier natively along it
    /// to the header's root io; the last part's witness walks it in circuit. Empty: today's form (the header's part ios tie). SCALE:
    /// O(log₂ k) words a record.
    #[serde(default)]
    pub paths: Vec<SpanPath>,
    /// ⭐⭐ SOLSTICE SC9b — at an EPOCH's last span, the epoch tree's root `I_end` its public end state opens to (bound by the epoch
    /// close's statement, `epoch_close_io`); zero at every other span (its chain states the tree in public form only, so no reader
    /// outside the part's custody learns a record's count). FORMAT (Solstice).
    #[serde(default)]
    pub i_close: [u32; RATE],
    /// ⭐⭐ SC9b — at an epoch's last span, the epoch's PAYING count on this shard (its tags past the seeded start, eight a payment),
    /// proven by the epoch close's statement: one number an epoch, read for the pools' credit; zero at every other span.
    #[serde(default)]
    pub w_close: u64,
    /// ⭐⭐ FIN-FOLD-WINDOW-SHARDS W1 (design doc 'FIN-FOLD-WINDOW-SHARDS' + REFINED) — for each certified tag of the window in this
    /// shard, the proof a node FOLLOWING the shard checks before adopting (`cert_proofs_hold`): the tag absent from the span's
    /// resulting epoch tree (neither spend won), or the certificate's own first output among a record's winners' leaves (the
    /// certified payment won). SCALE: one tree path a certified tag a span — certificates ride only a conflict. FORMAT (Solstice).
    #[serde(default)]
    pub cert_proofs: Vec<CertProof>,
}

/// ⭐⭐ FIN-FOLD-WINDOW-SHARDS W1 — one certified tag's outcome in a span, proven against the span's own public values.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CertProof {
    /// the tag is not in the span's resulting epoch tree: no spend of it won here
    Absent { tag: [u32; RATE], w: crate::epoch_imt::AbsentWitness },
    /// the certificate's own first output is leaf `pos` of record `record`'s winners: the certified payment won
    Won { tag: [u32; RATE], record: u32, pos: u32, path: Vec<[u32; RATE]> },
}

fn u32s_of(l: &Lanes) -> [u32; RATE] {
    l.map(|x| x.as_canonical_u32())
}

/// ⭐⭐ FIN-FOLD-WINDOW-SHARDS W1 — the custodian's proofs for `need` (each certified tag of the window in this shard with its
/// certificate's first output leaf), from the span's fold and its resulting tree. `None` when a certified tag was spent by a
/// winner that is NOT its certified payment — the fold's own rule makes that impossible, so this is a fold fault to refuse.
#[must_use]
pub fn cert_proofs_for(f: &SpanFold, tree_after: &EpochImt, need: &[(Lanes, Lanes)]) -> Option<Vec<CertProof>> {
    let mut out = Vec::with_capacity(need.len());
    for (tag, leaf) in need {
        if let Some(w) = tree_after.absent(tag) {
            out.push(CertProof::Absent { tag: u32s_of(tag), w });
            continue;
        }
        let (record, pos) = f.compact.iter().enumerate().find_map(|(r, (_, leaves))| leaves.iter().position(|l| l == leaf).map(|p| (r, p)))?;
        let path = crate::span_chain::leaf_path(&f.compact[record].1, pos)?;
        out.push(CertProof::Won { tag: u32s_of(tag), record: record as u32, pos: pos as u32, path: path.iter().map(u32s_of).collect() });
    }
    Some(out)
}

/// ⭐⭐ FIN-FOLD-WINDOW-SHARDS W2 — the FOLLOWER's check: every needed certified tag has a proof that holds against the span's
/// proven values (`i_root`, the resulting epoch tree's root; `ls`, the records' leaf roots), and the won form names the
/// certificate's OWN first output. A gap or a failing proof refuses the span proof.
#[must_use]
pub fn cert_proofs_hold(ls: &[[u32; RATE]], i_root: &Lanes, need: &[(Lanes, Lanes)], proofs: &[CertProof]) -> bool {
    need.iter().all(|(tag, leaf)| {
        let t = u32s_of(tag);
        proofs.iter().any(|p| match p {
            CertProof::Absent { tag: pt, w } => *pt == t && crate::epoch_imt::verify_absent(i_root, tag, w),
            CertProof::Won { tag: pt, record, pos, path } => {
                *pt == t
                    && ls.get(*record as usize).is_some_and(|root| {
                        let p: Vec<Lanes> = path.iter().map(lanes_of).collect();
                        crate::span_chain::leaf_holds(leaf, *pos as usize, &p, &lanes_of(root))
                    })
            }
        })
    })
}

/// ⭐⭐ SC9b — the tags one payment inserts into the epoch tree: its spend tag and claim tag (`BlockItems::from_payments`, the
/// fold's `a = e && k && w` insert). ⛔ EPOCH-PAYING-COUNT (lane speed5-b4, 2026-11-26): it read 8 (the decoy width), though the fold
/// inserts a payment's TWO tags and an object's own tags, so `8·w + seeded = n` failed at every close whose inserted count was not a
/// multiple of 8: that epoch's close had no proof.
pub const EPOCH_TAGS_A_PAYMENT: u64 = crate::tree_ssa::CANON_PAYMENT_TAGS as u64;

/// ⛔⭐ EPOCH-PAYING-COUNT — the paying count an epoch's close STATES, from its tree's count `n`. Under the pads ([`PADS_TIED`]) it is
/// 0 by rule and the close's circuit asserts exactly 0: every slot inserts its tags (pads too) and objects insert theirs, so no count
/// read from `n` is a payment count, its one reader credits nothing under the pads (`span_proof_tx::credit_epoch_payers`), and a
/// public per-epoch tag count would state a count (DIGITAL CASH). Without the pads: `(n − seeded) / EPOCH_TAGS_A_PAYMENT`, the
/// circuit's `w·EPOCH_TAGS_A_PAYMENT + seeded = n`. AI RESISTANT (a): the stated value is a public of the close's proof; a prover
/// stating another value meets the SSA door. SCALE: one word an epoch.
#[must_use]
pub fn epoch_paying_count(n: u64) -> u64 {
    if PADS_TIED {
        0
    } else {
        n.saturating_sub(EpochImt::new().count()) / EPOCH_TAGS_A_PAYMENT
    }
}

fn u32s(l: &Lanes) -> [u32; RATE] {
    core::array::from_fn(|i| l[i].as_canonical_u32())
}

fn lanes_of(u: &[u32; RATE]) -> Lanes {
    core::array::from_fn(|i| Fa4::from_u32(u[i]))
}

/// The leaves of a span proof's merge tree, as a verifier derives them.
/// ⭐ V3 WIDTH D5: `shapes[r]` — record r's part `(j, k)` of its block, from the node's own record map ((0, 1): a whole block).
/// ⭐ SOLSTICE SC5 (b/d) — one record's LOCKSTEP context (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md): the header's part ios of
/// its block (`BlockHeader::solstice_part_ios`) and the block's whole payment count. Under lockstep a block's k parts are records of
/// k SHARD chains at one index, so a part below the last is held to the header's io for its index (not to a sibling record in its
/// own span), and the last part's siblings ARE the header's other ios. `None`: D5's one-chain form (a block's parts are
/// consecutive records of one span).
/// ⭐ SC8b: the third value is the block's ledger-tree io (a record below the last is tied along its path to the root with it).
pub type Lockstep = Option<(Vec<Lanes>, usize, Option<Lanes>)>;

fn span_leaves(sp: &SpanProof, counts: &[usize], ledger_binds: &[usize], root_ios: &[Lanes], obj_ds: &[Lanes], cert_ds: &[Lanes], shapes: &[(usize, usize)], lockstep: &[Lockstep]) -> Option<Vec<(crate::tree_ssa::Kind, Lanes)>> {
    if cert_ds.len() != SPAN_FIXED_RECORDS {
        return None;
    }
    let lock = |r: usize| lockstep.get(r).and_then(Option::as_ref);
    if shapes.len() != SPAN_FIXED_RECORDS {
        return None;
    }
    let zero = [Fa4::ZERO; RATE];
    let part_d = |r: usize| -> Lanes { sp.parts.get(r).map_or(zero, lanes_of) };
    if ledger_binds.len() != SPAN_FIXED_RECORDS {
        return None;
    }
    if sp.chain.len() != SPAN_FIXED_RECORDS + 1 || sp.ts.len() != SPAN_FIXED_RECORDS || counts.len() != SPAN_FIXED_RECORDS || root_ios.len() != SPAN_FIXED_RECORDS || obj_ds.len() != SPAN_FIXED_RECORDS {
        return None;
    }
    part_shape_holds(Mode::Close, usize::from(closes_epoch(sp.span)), 0).then_some(())?;
    let st = |i: usize| (lanes_of(&sp.chain[i].0), (lanes_of(&sp.chain[i].1 .0), sp.chain[i].1 .1));
    let mut out = Vec::with_capacity(2 * SPAN_FIXED_RECORDS + 1);
    for r in 0..SPAN_FIXED_RECORDS {
        let (c0, b0) = st(r);
        let (c1, b1) = st(r + 1);
        let n = counts[r];
        let (j, k) = shapes[r];
        // ⭐ SC8b: a lockstep last part is path-form when the proof carries paths (the prover sets the last part's path exactly then)
        let role = record_role((j, k), part_role((j, k)) >= 2 && lock(r).is_some() && !sp.paths.is_empty());
        part_shape_holds(Mode::Block(0), n, role).then_some(())?;
        // the record's root slot and its siblings: a whole block's (today's), a part's own subtree io (carried), or a last part's
        // block root io (the header's) beside its siblings' carried subtree ios
        let (slot, siblings): (Lanes, Vec<Lanes>) = match role {
            0 => {
                if n > 0 {
                    out.push((crate::tree_ssa::block_root_kind(n, ledger_binds[r])?, root_ios[r]));
                } else if root_ios[r] != zero {
                    return None; // an empty block names no root
                }
                (root_ios[r], Vec::new())
            }
            1 => {
                if j + 1 >= k || n == 0 {
                    return None;
                }
                // ⭐ SC5: under lockstep the part's io is the header's for its index, never a stated value alone
                if let Some((ios, _, lio)) = lock(r) {
                    // ⭐ SC8b stage 4: a lock with no ios (its header under a parts root) ties the part by its path alone, below
                    if ios.is_empty() && sp.paths.is_empty() {
                        return None;
                    }
                    if !ios.is_empty() && (ios.len() != k || ios[j] != part_d(r)) {
                        return None;
                    }
                    // ⭐⭐ SC8b step 2: a proof that carries paths ties this part ALONG ITS PATH to the block's root io too — its stated
                    // subtree io, the path's siblings at `path_shape(j, k)`'s full steps and their payouts, the ledger-tree io and the
                    // ledger merge's payout recombine to the header's root io (`recombine_along`), so the header's k ios can leave
                    if !sp.paths.is_empty() {
                        let path = sp.paths.get(r)?;
                        let shape = path_shape(j, k);
                        if path.sibs.len() != shape.iter().filter(|s| s.0).count() || path.pays.len() != path.sibs.len() {
                            return None;
                        }
                        let mut it = path.sibs.iter().zip(&path.pays);
                        let steps: Vec<PathStep> = shape
                            .iter()
                            .map(|&(full, right)| match full {
                                true => it.next().map(|(sb, py)| PathStep { sibling: Some(lanes_of(sb)), right, payout: lanes_of(py) }),
                                false => Some(PathStep { sibling: None, right, payout: zero }),
                            })
                            .collect::<Option<_>>()?;
                        if recombine_along(&part_d(r), &steps, &(*lio)?, &lanes_of(&path.top)) != root_ios[r] {
                            return None;
                        }
                    }
                }
                (part_d(r), Vec::new())
            }
            _ if lock(r).is_some() => {
                // ⭐ SC5: the last part of a LOCKSTEP block: its siblings are the header's other part ios (they live in other shards'
                // records), the block's payments the header's whole count
                let (ios, total, _) = lock(r)?;
                if (!ios.is_empty() && ios.len() != k) || j + 1 != k {
                    return None;
                }
                out.push((crate::tree_ssa::block_root_kind(*total, ledger_binds[r])?, root_ios[r]));
                // ⭐ SC8b: a path-form last part names its path's siblings (the proof's), checked in circuit against the root io; ⭐ SC8b
                // stage 4: a lock with no ios admits the path form only
                if role & PATH_FORM != 0 {
                    (root_ios[r], sp.paths.get(r)?.sibs.iter().map(lanes_of).collect())
                } else if !ios.is_empty() {
                    (root_ios[r], ios[..k - 1].to_vec())
                } else {
                    return None;
                }
            }
            _ => {
                // the block's parts are records r − k + 1 … r, parts 0 … k − 1 of the same k, in order
                let first = r.checked_sub(k - 1)?;
                if (first..r).enumerate().any(|(i, q)| shapes[q] != (i, k)) {
                    return None;
                }
                let total: usize = counts[first..=r].iter().sum();
                out.push((crate::tree_ssa::block_root_kind(total, ledger_binds[r])?, root_ios[r]));
                (root_ios[r], (first..r).map(part_d).collect())
            }
        };
        if role != 1 && sp.parts.get(r).is_some_and(|d| lanes_of(d) != zero) {
            return None; // only a part below the last carries a subtree io
        }
        let io = block_fold_io(&c0, &c1, &b0, &b1, &slot, &obj_ds[r], &cert_ds[r], &lanes_of(&sp.ts[r]), sp.span * SPAN_FIXED_RECORDS as u64 + r as u64, sp.span, &siblings);
        out.push((part_kind(n, role), io));
    }
    let ts: Vec<Lanes> = sp.ts.iter().map(lanes_of).collect();
    // ⭐⭐ SC9b: an epoch's close states its end state (public form), the epoch tree's root and the epoch's paying count
    if closes_epoch(sp.span) {
        out.push((crate::tree_ssa::Kind::SpanCloseEpoch, epoch_close_io(&st(SPAN_FIXED_RECORDS).0, &lanes_of(&sp.c_end), &ts, sp.span, &st(SPAN_FIXED_RECORDS).1 .0, &lanes_of(&sp.i_close), sp.w_close)));
    } else {
        out.push((crate::tree_ssa::Kind::SpanClose, span_close_io(&st(SPAN_FIXED_RECORDS).0, &lanes_of(&sp.c_end), &ts, sp.span)));
    }
    Some(out)
}

/// ⭐ V2-c — PROVE a span: each block's fold and the close as their own proofs (parallel across provers), then merged with
/// the span's 16 block roots (`(kind, io, node proof)` each, the blocks' own) into one root. `None` when any part does not hold.
pub fn prove_span(c_start: &Lanes, before: &(Lanes, u64), f: &SpanFold, span: u64, roots: &[Option<(crate::tree_ssa::Kind, Lanes, Vec<u8>)>]) -> Option<SpanProof> {
    // ⛔ SPAN-DOUBLE MEMO REMOVED (lane speed5-tests, 2026-12-11; the real-work inventory's `span_fold_ssa::prove_span <
    // span_prover::spawn_prove` root, 5.5 % of run 401dcdc7c's busy samples, in 5 tests): the 12-09 memo saved `fold_builder` runs,
    // which SPAN-IO-DOUBLE (12-11) replaced by the native `part_statement`. MEASURED on 401dcdc7c: its key — a Debug print of the
    // whole fold and every root, then hashed — took 1,525 samples (`format_inner` 1,175, `blake3::hash` 350) while the proving it
    // saved took 3 (`prove_span_uncached`). The double is a pure function of its inputs, so the same span proved twice is the same
    // proof without it (`span_double_*` pins).
    prove_span_uncached(c_start, before, f, span, roots)
}

/// [`prove_span`] without the simulator's memo: the one prover every real node runs.
fn prove_span_uncached(c_start: &Lanes, before: &(Lanes, u64), f: &SpanFold, span: u64, roots: &[Option<(crate::tree_ssa::Kind, Lanes, Vec<u8>)>]) -> Option<SpanProof> {
    // a record carries its block's root when it is the whole block or its last part and holds payments (D5)
    let wants_root = |r: usize| record_role(f.parts[r].0, f.paths[r].is_some()) != 1 && !f.pay[r].is_empty();
    if roots.len() != SPAN_FIXED_RECORDS || f.chain.first() != Some(&(*c_start, *before)) || (0..SPAN_FIXED_RECORDS).any(|r| roots[r].is_some() != wants_root(r)) {
        eprintln!(
            "[span-prove] ⛔ the span's inputs: {} root slot(s), start {}, roots where wanted {}",
            roots.len(),
            if f.chain.first() == Some(&(*c_start, *before)) { "held" } else { "NOT the fold's" },
            roots.len() == SPAN_FIXED_RECORDS && (0..SPAN_FIXED_RECORDS).all(|r| roots[r].is_some() == wants_root(r))
        );
        return None;
    }
    let part = |mode: Mode, kind: crate::tree_ssa::Kind| -> Option<(crate::tree_ssa::Kind, Lanes, Vec<u8>)> {
        let (n, role) = match mode {
            Mode::Block(r) => (f.pay[r].len(), record_role(f.parts[r].0, f.paths[r].is_some())),
            _ => (usize::from(closes_epoch(span)), 0),
        };
        // each refusal names its step (a mode and counts only: the span's own public shape). The double reads no program, so it
        // lays none (MEASURED 12-09: the first span of a run took 12-13 s laying every part shape once); it keeps the one refusal a
        // program would add before any laying, a part of more than PAY payments
        let armed = crate::tree_ssa::sim_double_armed();
        let prog_shape = if armed {
            if mode != Mode::Close && n > PAY {
                eprintln!("[span-prove] ⛔ {mode:?}: no part program for {n} payment(s), role {role}");
                return None;
            }
            None
        } else {
            let Some(p) = part_program(mode, n, role) else {
                eprintln!("[span-prove] ⛔ {mode:?}: no part program for {n} payment(s), role {role}");
                return None;
            };
            Some(p)
        };
        let Some(prog_shape) = prog_shape else {
            // ⭐ SPAN-DOUBLE (lane speed5-tests, 2026-12-09): the simulator's double of a span part — its io is the statement the
            // real part proves, and the marker stands in for the WHIR proof (`verify_node_io_at`'s double reads it). MEASURED why:
            // the span-prover thread proved every part for real (`prove_span` → `ssa_door::prove_at`, the hottest frame of the
            // cash-out UI quick proof).
            // ⭐ SPAN-IO-DOUBLE (lane speed5-tests, 2026-12-11): the io is [`part_statement`], the native function `fold_build` states, so
            // the double re-runs no circuit. MEASURED why (the `sample` files of the ecosystem run of 9ec586fcf): the values-only
            // builder (`fold_build`, every in-circuit IMT insert and sponge re-hashed in Poseidon2) was 3,874 of 10,710 busy samples,
            // the largest left once the DA commit had its double. What it checked: that the circuit's recomputation equals the
            // native fold `fold_span_why` had already made and checked, which holds for every honest fold by the circuit's own
            // contract (a forged witness is refused by `fold_span_why` and by every verifier, never by this builder: `prove_span`
            // takes no lie). Held by `tests::span_values_only_builder_is_fold_builders_statement_and_checks` (`part_statement` is the
            // builder's statement for every part) and `tests::span_double_the_double_parts_io_is_the_real_provers_statement`.
            let io = part_statement(mode, c_start, before, f, span);
            return Some((kind.clone(), io, crate::tree_ssa::double_node(kind, io, 0)?));
        };
        let b = fold_builder(mode, c_start, before, f, span, None);
        if b.mismatch.is_some() {
            eprintln!("[span-prove] ⛔ {mode:?}: the part's builder mismatched");
            return None;
        }
        let (rows, prog) = crate::ssa::lay(&b).ok()?;
        if prog.nvars != prog_shape.nvars {
            return None;
        }
        let cols = crate::ssa::execute(&b, &rows, &prog).ok()?;
        let proof = crate::ssa_door::prove(&prog, cols)?;
        let io: Lanes = core::array::from_fn(|l| b.val(prog.statement[l]));
        Some((kind.clone(), io, crate::tree_ssa::node_of(kind, prog.nvars, proof, &io)?))
    };
    let mut jobs: Vec<(Mode, crate::tree_ssa::Kind)> = (0..SPAN_FIXED_RECORDS)
        .map(|r| (Mode::Block(r), part_kind(f.pay[r].len(), record_role(f.parts[r].0, f.paths[r].is_some()))))
        .collect();
    jobs.push((Mode::Close, if closes_epoch(span) { crate::tree_ssa::Kind::SpanCloseEpoch } else { crate::tree_ssa::Kind::SpanClose }));
    // ⭐ SPAN-DOUBLE-PAR (lane speed5-tests, 2026-12-09): under the simulator's double the 17 parts are independent native builds
    // (every check of `fold_builder` still runs), so they run on the pool, each worker armed for the call and restored after (the
    // arm is per thread). The real prover keeps one part at a time (phone-class RAM). MEASURED why: `seat`'s wallet waited
    // 41.6 s on evidence behind spans of 6-14 s each, the sampled wall inside `fold_builder`'s builder ops.
    let built: Vec<Option<(crate::tree_ssa::Kind, Lanes, Vec<u8>)>> = if crate::tree_ssa::sim_double_armed() {
        use rayon::prelude::*;
        jobs.par_iter()
            .map(|(mode, kind)| {
                let was = crate::tree_ssa::sim_double_armed();
                crate::tree_ssa::arm_sim_double(true);
                let out = part(*mode, kind.clone());
                crate::tree_ssa::arm_sim_double(was);
                out
            })
            .collect()
    } else {
        jobs.iter().map(|(mode, kind)| part(*mode, kind.clone())).collect()
    };
    let mut level: Vec<(crate::tree_ssa::Kind, Lanes, Vec<u8>)> = Vec::with_capacity(2 * SPAN_FIXED_RECORDS + 1);
    for (r, root) in roots.iter().enumerate() {
        if let Some(root) = root {
            level.push(root.clone());
        }
        level.push(built[r].clone()?);
    }
    level.push(built[SPAN_FIXED_RECORDS].clone()?);
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(crate::tree_ssa::FAN_IN));
        for c in level.chunks(crate::tree_ssa::FAN_IN) {
            let kinds: Vec<crate::tree_ssa::Kind> = c.iter().map(|x| x.0.clone()).collect();
            // the one merge io (`tree_ssa::merge_io`): a span tree's merge names no payout
            let zero = [Fa4::ZERO; RATE];
            let io = crate::tree_ssa::merge_io(&c.iter().map(|x| x.1).collect::<Vec<_>>(), &zero);
            let Some(merged) = crate::tree_ssa::prove_merge_nodes(c, &zero) else {
                // which child's stated kind or io is not its node's own (a root a block carried, or a part above)
                let bad: Vec<String> = c
                    .iter()
                    .enumerate()
                    .filter_map(|(i, x)| {
                        let what = |k: &crate::tree_ssa::Kind| format!("{k:?}").chars().take(48).collect::<String>();
                        match postcard::from_bytes::<crate::tree_ssa::NodeProof>(&x.2) {
                            Err(_) => Some(format!("{i}: no node proof")),
                            Ok(n) if n.kind != x.0 => Some(format!("{i}: kind stated {} vs node {}", what(&x.0), what(&n.kind))),
                            Ok(n) if n.io != x.1.map(|v| v.as_canonical_u32()) => Some(format!("{i}: io differs, kind {}", what(&x.0))),
                            Ok(_) => None,
                        }
                    })
                    .collect();
                eprintln!("[span-prove] ⛔ a merge of {} did not prove: {}", c.len(), bad.join(" · "));
                return None;
            };
            next.push((crate::tree_ssa::Kind::Merge(kinds), io, merged));
        }
        level = next;
    }
    let (_, _, root) = level.pop()?;
    Some(SpanProof {
        shard: 0,
        span,
        // ⭐⭐ SC9b: the chain in PUBLIC form (`public_state`); an epoch's close also states its root and paying count
        chain: f.chain.iter().map(|(c, st)| { let p = public_state(st); (u32s(c), (u32s(&p.0), p.1)) }).collect(),
        i_close: if closes_epoch(span) { f.chain.last().map_or([0; RATE], |x| u32s(&x.1 .0)) } else { [0; RATE] },
        w_close: if closes_epoch(span) { f.chain.last().map_or(0, |x| epoch_paying_count(x.1 .1)) } else { 0 },
        ts: f.records.iter().map(|x| u32s(&x.0)).collect(),
        c_end: u32s(&f.c_end),
        root,
        parts: (0..SPAN_FIXED_RECORDS).map(|r| if part_role(f.parts[r].0) == 1 { u32s(&f.records[r].2) } else { [0; RATE] }).collect(),
        ls: f.records.iter().map(|x| u32s(&x.1)).collect(), // ⭐ SC6 (1)
        s_root: u32s(&f.s_root),
        // ⭐ SC8b: each record's part path, when any record carries one (one entry a record, a default for the rest)
        paths: if f.paths.iter().any(Option::is_some) { f.paths.iter().map(|p| p.clone().unwrap_or_default()).collect() } else { Vec::new() },
        // FIN-FOLD-WINDOW-SHARDS W1: set by the custodian from the window's certified tags (`cert_proofs_for`)
        cert_proofs: Vec::new(),
    })
}

/// ⭐ V2-c — VERIFY a span proof against what a node holds: its `(C, I, n)` at the span's start (`held`), and the span's 16
/// headers' payment counts and block-root ios. Returns the span's end `(C_end, (I, n))` to adopt. §9.6: (1) PoW — each block's own;
/// (2) one merge proof by the SSA door, every leaf's io derived HERE from the node's own values and the headers; (3) value: each
/// payment's conservation is its block root's (merged here), the fold admits only those payments' outputs; (4) a replay is
/// refused by the epoch tree inside the fold; (5) one verification a span; (6) parity: `verify_block_root` + `decide_at_fold`
/// + the canon step, all inside; (7) constant in the bonded set; (8) AI resistance (a).
#[must_use]
/// ⭐ V3 WIDTH D5: `shapes` — every record's part `(j, k)` of its block ((0, 1) for a whole block, today's record).
#[allow(clippy::too_many_arguments)]
pub fn verify_span(held: &(Lanes, (Lanes, u64)), sp: &SpanProof, counts: &[usize], ledger_binds: &[usize], root_ios: &[Lanes], obj_ds: &[Lanes], cert_ds: &[Lanes], shapes: &[(usize, usize)], lockstep: &[Lockstep]) -> Option<(Lanes, (Lanes, u64))> {
    let first = sp.chain.first()?;
    if (lanes_of(&first.0), (lanes_of(&first.1 .0), first.1 .1)) != *held {
        return None;
    }
    let leaves = span_leaves(sp, counts, ledger_binds, root_ios, obj_ds, cert_ds, shapes, lockstep)?;
    if !crate::tree_ssa::verify_merged(&leaves, counts.iter().sum(), &sp.root) {
        return None;
    }
    // ⭐ SC6 (1): the exposed leaf roots and sorted root ARE the chain's: stepped natively from the held start to the proven end
    if span_inputs_of(sp).is_none() {
        return None;
    }
    let last = sp.chain.last()?;
    Some((lanes_of(&sp.c_end), (lanes_of(&last.1 .0), last.1 .1)))
}

/// ⭐ SOLSTICE SC6 (1) — a span proof's per-record `(L_r, T_r)` and its `S`, when they step its chain exactly: from `chain[0]` (the
/// start [`verify_span`] holds to the node's own end) record by record (`span_chain::record_step_of`, index `span · 16 + r`, each
/// step equal to the next `chain` entry) and then the span step (`span_chain::span_step_of`) to `c_end` (the end the merged proof
/// proves). `None` for any other shape or a value off the chain (a Poseidon2 collision otherwise). AI RESISTANT (a).
#[must_use]
pub fn span_inputs_of(sp: &SpanProof) -> Option<(Vec<(Lanes, Lanes)>, Lanes)> {
    if sp.ls.len() != SPAN_FIXED_RECORDS || sp.ts.len() != SPAN_FIXED_RECORDS || sp.chain.len() != SPAN_FIXED_RECORDS + 1 {
        return None;
    }
    let mut c = lanes_of(&sp.chain[0].0);
    let mut out = Vec::with_capacity(SPAN_FIXED_RECORDS);
    for r in 0..SPAN_FIXED_RECORDS {
        let (l, t) = (lanes_of(&sp.ls[r]), lanes_of(&sp.ts[r]));
        c = crate::span_chain::record_step_of(&c, &l, &t, sp.span * SPAN_FIXED_RECORDS as u64 + r as u64);
        if c != lanes_of(&sp.chain[r + 1].0) {
            return None;
        }
        out.push((l, t));
    }
    let s = lanes_of(&sp.s_root);
    (crate::span_chain::span_step_of(&c, &s, sp.span) == lanes_of(&sp.c_end)).then_some((out, s))
}

#[cfg(test)]
mod sc6_tests {
    use super::*;

    /// ⭐ SOLSTICE SC6 (1) — A SPAN PROOF'S LEAF ROOTS AND SORTED ROOT ARE ITS CHAIN'S: built as the fold builds them (record steps,
    /// then the span step), `span_inputs_of` returns them; a leaf root moved at one record, another sorted root, a tag digest moved,
    /// a record dropped, or a chain entry that is not the step from the one before are refused. CALIBRATION: the honest span.
    #[test]
    fn sc6_a_span_proofs_leaf_roots_and_sorted_root_are_its_chains() {
        let lanes = |k: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64((k * 0x9E37 + i as u64 * 7919 + 3) % 2_130_706_433)) };
        let span = 5u64;
        let (mut c, mut chain, mut ls, mut ts) = (lanes(1), Vec::new(), Vec::new(), Vec::new());
        for r in 0..SPAN_FIXED_RECORDS as u64 {
            chain.push((u32s(&c), ([0u32; RATE], 0u64)));
            let (l, t) = (lanes(100 + r), lanes(200 + r));
            c = crate::span_chain::record_step_of(&c, &l, &t, span * SPAN_FIXED_RECORDS as u64 + r);
            ls.push(u32s(&l));
            ts.push(u32s(&t));
        }
        chain.push((u32s(&c), ([0u32; RATE], 0u64)));
        let s = lanes(999);
        let c_end = crate::span_chain::span_step_of(&c, &s, span);
        let sp = SpanProof { span, chain, ts, c_end: u32s(&c_end), root: Vec::new(), parts: Vec::new(), shard: 2, ls, s_root: u32s(&s), paths: Vec::new(), i_close: [0; RATE], w_close: 0, cert_proofs: Vec::new() };
        let (got, got_s) = span_inputs_of(&sp).expect("CALIBRATION: the honest span's inputs");
        assert_eq!(got.len(), SPAN_FIXED_RECORDS);
        assert_eq!((got[7].0, got[7].1, got_s), (lanes(107), lanes(207), s), "⛔ the inputs returned are not the span's");
        let mut bad = sp.clone();
        bad.ls[3][0] ^= 1;
        assert!(span_inputs_of(&bad).is_none(), "⛔ LIE: a moved leaf root passed");
        let mut bad = sp.clone();
        bad.s_root[1] ^= 1;
        assert!(span_inputs_of(&bad).is_none(), "⛔ LIE: another sorted root passed");
        let mut bad = sp.clone();
        bad.ts[15][2] ^= 1;
        assert!(span_inputs_of(&bad).is_none(), "⛔ LIE: a moved tag digest passed");
        let mut bad = sp.clone();
        bad.ls.pop();
        assert!(span_inputs_of(&bad).is_none(), "⛔ LIE: a span missing a record passed");
        let mut bad = sp.clone();
        bad.chain[9].0[0] ^= 1;
        assert!(span_inputs_of(&bad).is_none(), "⛔ LIE: a chain entry off the step passed");
    }
}

#[cfg(test)]
mod v3_width_tests {
    use super::*;

    /// ⭐ SOLSTICE V3 WIDTH D5 — A WIDE BLOCK'S RECORDS RECOMBINE TO ITS ROOT io: for blocks of 1 … 256 payments (one part, and 2,
    /// 3, 4, 8 parts, full and short), each record's `part_io` over its 32 payments and its own payouts, recombined with the ledger
    /// and the payouts above (`recombine_io`), is EXACTLY `block_root_io` over the whole block — with payouts and without — so the
    /// header io a one-record block names today is the one a k-record block's last part proves. A payout moved between two parts
    /// changes it.
    #[test]
    fn v3w_the_records_recombine_to_the_blocks_root_io_at_every_width() {
        let lanes = |k: u64| -> Lanes { core::array::from_fn(|i| Fa4::from_u64((k * 0x9E37 + i as u64 * 7919 + 1) % 2_130_706_433)) };
        let ledger = lanes(7);
        for &n in &[1usize, 5, 16, 17, 32, 33, 40, 64, 100, 128, 256] {
            let pre: Vec<Vec<Fa4>> = (0..n).map(|i| lanes(100 + i as u64).to_vec()).collect();
            for named in [false, true] {
                // ⭐ U1h-B8c-2: one payout a PAID merge (the merges between parts are unpaid)
                let m = crate::tree_ssa::paid_merges(&crate::tree_ssa::block_tree(n)).len();
                let payouts: Vec<Lanes> = if named { (0..m).map(|i| lanes(5_000 + i as u64)).collect() } else { Vec::new() };
                let (per, upper) = crate::tree_ssa::split_payouts(n, &payouts).expect("one payout a paid merge, or none");
                let chunks: Vec<&[Vec<Fa4>]> = pre.chunks(crate::tree_ssa::PART_PAYMENTS).collect();
                let lift = chunks.len() > 1;
                let d: Vec<Lanes> = chunks.iter().zip(&per).map(|(c, p)| part_io(c, p, lift)).collect();
                let want = block_root_io(&pre, &ledger, &payouts);
                assert_eq!(recombine_io(&d, &ledger, &upper), want, "⛔ the records do not recombine at n = {n} (payouts named: {named})");
                if named && n > crate::tree_ssa::PART_PAYMENTS {
                    let mut moved = payouts.clone();
                    moved.swap(0, m - 2);
                    assert_ne!(block_root_io(&pre, &ledger, &moved), want, "⛔ a payout moved between parts kept the io");
                }
            }
        }
    }
}

#[cfg(test)]
mod af125_object_leaf_tests {
    use super::*;

    #[test]
    fn object_digest_reuse_keeps_every_slot_and_item_boundary() {
        // The original flat preimage, independent of the memo key.
        let reference = |items: &[Item]| {
            let mut w = vec![Fa4::ZERO; RATE * (1 + 2 * (EV - OBJ_AT))];
            w[0] = Fa4::from_u32(O_DOMAIN);
            let mut i = RATE;
            for item in items {
                for (j, t) in item.tags.iter().chain(&item.outputs).enumerate() {
                    w[i..i + RATE].copy_from_slice(t);
                    w[i + RATE] = Fa4::from_u32(1 + 2 * u32::from(j != 0) + 4 * u32::from(j < item.tags.len()));
                    i += 2 * RATE;
                }
            }
            sponge_words(&w)
        };
        let row = Item { tags: vec![l(403), l(404)], outputs: vec![l(405)] };
        let same = core::slice::from_ref(&row);
        let first = reference(same);
        assert_eq!(objects_digest(same), Some(first));
        // Keep the operation count independent of eviction by concurrent tests.
        let mut block = BlockItems::from_payments(0, Vec::new()).unwrap();
        block.objects.push(row.clone());
        let ev = events_of(&block).unwrap();
        let cache = ObjectMemo::new([None; OBJECT_CACHE_SLOTS]);
        let hash = || hash_object_slots(&ev[OBJ_AT..], &cache);
        assert_eq!(hash(), first);
        OBJECT_SPONGES.with(|n| n.set(0));
        for _ in 0..16 {
            assert_eq!(hash(), first);
        }
        let repeated = OBJECT_SPONGES.with(|n| n.get());
        eprintln!("repeated populated object digests cost {repeated} sponges");
        // Same bucket, different complete key. The old result must be ignored.
        {
            let mut guard = cache.lock().unwrap();
            let (key, digest) = guard.iter_mut().flatten().next().unwrap();
            key[31] ^= 1;
            digest[0] += Fa4::ONE;
        }
        assert_eq!(hash(), first);
        assert_eq!(OBJECT_SPONGES.with(|n| n.get()), repeated + 1);
        assert_eq!(hash(), first);
        assert_eq!(OBJECT_SPONGES.with(|n| n.get()), repeated + 1);
        let locked = cache.lock().unwrap();
        assert_eq!(hash(), first);
        drop(locked);
        for _ in 0..16 { assert_eq!(objects_digest(same), Some(first)); }
        for items in [
            vec![Item { tags: vec![l(403)], outputs: vec![] }, Item { tags: vec![l(404)], outputs: vec![l(405)] }],
            vec![Item { tags: vec![l(403)], outputs: vec![l(404), l(405)] }],
            vec![Item { tags: vec![l(404), l(403)], outputs: vec![l(405)] }],
            vec![Item { tags: row.tags.clone(), outputs: vec![[Fa4::ZERO; RATE]] }],
        ] {
            let expected = reference(&items);
            assert_ne!(first, expected);
            assert_eq!(objects_digest(&items), Some(expected));
        }
        for i in 0..129 {
            let items = [Item { tags: vec![l(i)], outputs: vec![l(900 + i)] }];
            assert_eq!(objects_digest(&items), Some(reference(&items)));
        }
        assert_eq!(objects_digest(same), Some(first));
        assert!(objects_digest(&[Item { tags: vec![l(1); EV + 1], outputs: vec![] }]).is_none());
        assert_eq!(repeated, 0);
    }

    #[test]
    fn empty_object_region_shares_only_exact_padding() {
        let mut baseline = vec![Fa4::ZERO; RATE * (1 + 2 * (EV - OBJ_AT))];
        baseline[0] = Fa4::from_u32(O_DOMAIN);
        let expected = sponge_words(&baseline);
        assert_eq!(objects_digest(&[]), Some(expected));
        OBJECT_SPONGES.with(|n| n.set(0));
        for _ in 0..16 {
            assert_eq!(objects_digest(&[]), Some(expected));
        }
        let calls = OBJECT_SPONGES.with(|n| n.get());
        eprintln!("repeated empty object digests cost {calls} sponges");
        assert_eq!(objects_digest(&[Item { tags: vec![], outputs: vec![] }]), None);
        for (tags, outputs) in [(vec![l(1)], vec![]), (vec![], vec![[Fa4::ZERO; RATE]])] {
            let result = objects_digest(&[Item { tags, outputs }]).expect("valid item");
            assert_ne!(result, expected);
        }
        assert_eq!(objects_digest(&[]), Some(expected));
        assert_eq!(calls, 0);
    }

    fn l(k: u64) -> Lanes {
        core::array::from_fn(|i| Fa4::from_u64((k * 0x9E37 + i as u64 * 7919 + 11) % 2_130_706_433))
    }

    /// ⛔ A-F125 — A WINNING OBJECT'S CREDITED NOTES ARE RECORD LEAVES, A LOSER'S ARE NOT, AND THE HEADER DIGEST BINDS THEM: a block
    /// of no payments and two objects — one spending a fresh tag and crediting two notes, one spending a tag the epoch tree
    /// already holds and crediting one — folds to exactly the winner's two leaves (in carried order); the objects digest moves
    /// when a credited note is added, dropped, or laid as a tag instead (the `k` flag is bound), so a relay cannot change which
    /// notes get leaves without changing the block.
    #[test]
    fn af125_a_winning_objects_notes_are_leaves_and_the_digest_binds_them() {
        let mut imt = EpochImt::new();
        imt.insert(&l(900)).expect("the spent tag enters the epoch tree");
        let win = Item { tags: vec![l(1)], outputs: vec![l(10), l(11)] };
        let lose = Item { tags: vec![l(900)], outputs: vec![l(20)] };
        let b = BlockItems { index: 0, items: Vec::new(), payments: Vec::new(), objects: vec![win.clone(), lose.clone()], ledger_io: [Fa4::ZERO; RATE], payouts: Vec::new(), part: (0, 1), siblings: Vec::new(), upper: Vec::new(), refused: Vec::new(), refused_pay: Vec::new(), cert_list: Vec::new(), path: None, tie: None };
        let (tags, outs, lost) = fold_block_native(&mut imt, &b).expect("the block's shape");
        assert_eq!(tags, vec![l(1)], "⛔ only the winner's tag is admitted");
        assert_eq!(outs, vec![l(10), l(11)], "⛔ the winning object's credited notes are not exactly the record's leaves");
        assert_eq!(lost, vec![1], "⛔ the object spending a held tag did not lose");
        let d = objects_digest(&[win.clone(), lose.clone()]).expect("lays");
        let added = Item { outputs: vec![l(10), l(11), l(12)], ..win.clone() };
        let dropped = Item { outputs: vec![l(10)], ..win.clone() };
        let as_tag = Item { tags: vec![l(1), l(10)], outputs: vec![l(11)] }; // the same lanes in the same slots: only `k` moves
        for (what, w) in [("added", added), ("dropped", dropped), ("laid as a tag", as_tag)] {
            assert_ne!(objects_digest(&[w, lose.clone()]).expect("lays"), d, "⛔ a credited note {what} kept the objects digest");
        }
        // ⛔ A-F125: an object the FOLD refused (its own door) loses though its tags are fresh — no tag admitted, no leaf
        let mut imt_r = EpochImt::new();
        let fresh = Item { tags: vec![l(2)], outputs: vec![l(40)] };
        let b_r = BlockItems { objects: vec![fresh.clone(), win.clone()], refused: vec![0], ..b.clone() };
        let (t_r, o_r, lost_r) = fold_block_native(&mut imt_r, &b_r).expect("lays");
        assert_eq!((t_r, o_r, lost_r), (vec![l(1)], vec![l(10), l(11)], vec![0]), "⛔ a refused object's tag or note entered the record");
        // an object crediting a note with no tag of its own is an item that always wins (it names no conflict)
        let mut imt2 = EpochImt::new();
        let tagless = Item { tags: Vec::new(), outputs: vec![l(30)] };
        let b2 = BlockItems { objects: vec![tagless], ..b.clone() };
        assert_eq!(fold_block_native(&mut imt2, &b2).expect("lays").1, vec![l(30)], "⛔ a tagless object's note has no leaf");
    }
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

    /// Sixteen blocks of [`PAY`] payments each (leaf preimages of the canon form's length, the events at their offsets);
    /// block 3's payment 4 spends block 1's payment 0's nullifier as its claim tag (a double spend in the epoch) and block 5's
    /// payment 7 spends its own payment 2's claim tag (a double spend inside a block).
    fn blocks(first: u64) -> Vec<BlockItems> {
        let len = crate::tree_ssa::canon_leaf_len().expect("the canon form lays");
        let (o0, o1, nfo, t1o) = crate::tree_ssa::SPEND_BIND_OFFSETS;
        let mut pays: Vec<Vec<Vec<Fa4>>> = (0..SPAN_FIXED_RECORDS as u64)
            .map(|r| {
                let i = first + r;
                (0..PAY as u64)
                    .map(|p| {
                        let mut w: Vec<Fa4> = (0..len as u64).map(|k| lanes(7_000_000 + i * 100_000 + p * 1_000 + k)[0]).collect();
                        for (at, v) in [(o0, 1u64), (o1, 2), (nfo, 3), (t1o, 4)] {
                            w[at..at + RATE].copy_from_slice(&lanes(i * 10_000 + p * 10 + v));
                        }
                        w[EPOCH_AT..EPOCH_AT + RATE].copy_from_slice(&epoch_lanes(span_of(first)));
                        w
                    })
                    .collect()
            })
            .collect();
        let held: Lanes = lanes_at(&pays[1][0], nfo);
        pays[3][4][t1o..t1o + RATE].copy_from_slice(&held);
        let mine: Lanes = lanes_at(&pays[5][2], t1o);
        pays[5][7][nfo..nfo + RATE].copy_from_slice(&mine);
        // ⭐ SOLSTICE V3 piece 1b: block 3's payment 6 reuses LOSER payment 4's own nullifier — a conflict in the BLOCK-LOCAL set
        // (payment 4 lost, so its tag never entered the epoch tree): the second conflict kind
        let lost: Lanes = lanes_at(&pays[3][4], nfo);
        pays[3][6][t1o..t1o + RATE].copy_from_slice(&lost);
        // ⭐⭐ SC9-PADS (PADS_TIED): a full part's record is TIED in production (`record_is_tied`), so the fixture's full records carry
        // their tie's listed leaves (one a paid merge, the producer fee leaf last; each credited as given), never the pre-pad form
        pays.into_iter()
            .enumerate()
            .map(|(r, p)| {
                let mut b = BlockItems::from_payments(first + r as u64, p).expect("the block's shape");
                if record_is_tied(b.payments.len()) {
                    b.tie = Some(TiedPart { leaves: (0..tied_leaf_count() as u64).map(|k| lanes(9_000_000 + r as u64 * 1_000 + k)).collect() });
                }
                b
            })
            .collect()
    }

    /// ⭐ U1h-B8c PIN — A RECORD CARRIES ITS PAYOUTS AS DERIVED LEAVES: a whole block of `PAY` payments with its `PAY` payout openings
    /// lays one payout slot each from `PAYOUT_AT`, each slot's leaf `payout_leaf` of its opening (the commitment
    /// `credit_is_authorised` recomputes: `asset_note_cm(PAYOUT_SHARE, USDm, o)`), every one admitted by the fold (no tag: never a
    /// loser) after the payments' outputs; a part of 32 carries 31 (its in-part merges), a part's empty record none; the objects start
    /// at `OBJ_AT` after them; a changed opening changes its leaf (the fold program's in-circuit derivation binds the slot to it).
    /// TWO-PARTY-REVIEWED: the two sides are the prover, which seals its payout note under its opening (`ProverPayoutTx::seal`, the
    /// note's commitment `asset_note_cm(share, USDm, o)`), and every node, which derives the same commitment from the public opening
    /// alone (`payout_leaf`, natively at its canon step and in the span proof's fold program); the pin holds the derivation equal to
    /// the commitment the prover's note has, through one definition on each side.
    #[test]
    fn u1h_b8c_a_record_carries_its_payouts_as_derived_leaves() {
        // a whole block every merge; a part below the last its in-part merges; the last its in-part merges and the block's top
        assert_eq!((record_payout_count(PAY, 0), record_payout_count(PAY, 1), record_payout_count(PAY, 4), record_payout_count(0, 0)), (PAY, PAY - 1, PAY, 0));
        let mut b = blocks(0).remove(0);
        b.payouts = (0..PAY as u64).map(|i| lanes(900_000 + i)).collect();
        let ev = events_of(&b).expect("a record's events");
        for i in 0..PAY {
            let x = &ev[PAYOUT_AT + i];
            assert!(x.e && !x.k && !x.s, "⛔ payout slot {i} is not one output item");
            assert_eq!(x.t, payout_leaf(&b.payouts[i]), "⛔ payout slot {i} is not its opening's note");
        }
        let want = usdm_decider::whir_rec_block::asset_note_cm(PAYOUT_SHARE, usdm_decider::whir_rec_block::USDM_ASSET_TAG, core::array::from_fn(|l| u64::from(b.payouts[0][l].as_canonical_u32())));
        assert_eq!(payout_leaf(&b.payouts[0]).map(|x| u64::from(x.as_canonical_u32())), want, "⛔ the leaf is not the payout's commitment");
        let mut imt = EpochImt::new();
        let (_, outs, lost) = fold_block_native(&mut imt, &b).expect("the record folds");
        for i in 0..PAY {
            assert!(outs.contains(&payout_leaf(&b.payouts[i])), "⛔ payout {i}'s leaf was not admitted");
        }
        assert!(lost.iter().all(|&ii| ii < b.items.len()), "⛔ a payout was counted a loser");
        // a part of 32 carries its 31 in-part payouts; a changed opening, another leaf
        let mut p = b.clone();
        p.part = (0, 2);
        p.payouts.truncate(PAY - 1);
        assert_eq!(p.payout_items().len(), PAY - 1, "⛔ a part does not carry its in-part payouts only");
        let mut q = b.clone();
        q.payouts[3][0] += Fa4::ONE;
        // CHAIN-OBJECT: a test fixture's payout list (`Block::solstice_payouts` in the node), read, never moved
        assert_ne!(q.payout_items()[3].1.outputs[0], b.payout_items()[3].1.outputs[0], "⛔ a changed opening kept its leaf");
        // the objects start after the payout region
        assert_eq!(OBJ_AT, PAYOUT_AT + PAYOUT_SLOTS, "⛔ the object region overlaps the payouts");
    }

    /// ⭐⭐ U1h-B8c-2b PIN — THE FUNDING BOUND: a record's payouts create no value its winners did not pay. A zero opening lays
    /// nothing; with fewer winning payments than nonzero openings (a payment that loses at its conflict), only the FIRST `W`
    /// payouts are live and the rest credit nothing — natively (`fold_block_native`, `fold_span`) and in the part fold program,
    /// which lays the honest record with no failed constraint and refuses a dead payout called live and a live one called dead.
    /// TWO-PARTY-REVIEWED: the two sides are every node's native block fold (`fold_block_native`, its canon step) and the prover's
    /// part fold program (`fold_builder`, through `fold_span`'s witness); the pin asserts the two credit the same payouts.
    /// ⭐ SPAN-DOUBLE — the simulator's span-part double states exactly what the real prover proves: for every record of a fixture
    /// span (payments, two conflict kinds, tied records) and its close, the io the double reads (the builder's own statement values)
    /// is the laid program's statement — the io `prove_span`'s real path puts in its node — at the program's registered shape. The
    /// double's kind is the same `kind` argument and its payment count `node_of`'s 0, so only the io could drift; this holds it.
    /// TWO-PARTY-REVIEWED: the two sides are the double's statement reading and the real prover's laid program, compared here; the
    /// node-level parties (a producer's span, a peer's `verify_span`) meet in the netsim quick proofs that run the double.
    #[test]
    fn span_double_the_double_parts_io_is_the_real_provers_statement() {
        let first = 64 * SPAN_FIXED_RECORDS as u64;
        let bl = blocks(first);
        let mut imt = EpochImt::new();
        let g = lanes(5);
        let before = (imt.root(), imt.count());
        let f = fold_span(&g, &mut imt, &bl).expect("the span folds");
        let span = span_of(first);
        let mut modes: Vec<(Mode, usize, usize)> = (0..SPAN_FIXED_RECORDS)
            .map(|r| (Mode::Block(r), f.pay[r].len(), record_role(f.parts[r].0, f.paths[r].is_some())))
            .collect();
        modes.push((Mode::Close, usize::from(closes_epoch(span)), 0));
        for (mode, n, role) in modes {
            let shape = part_program(mode, n, role).expect("the part's program registers");
            let b = fold_builder(mode, &g, &before, &f, span, None);
            assert!(b.mismatch.is_none(), "⛔ the honest fixture part mismatched");
            assert_eq!(b.statement.len(), RATE, "⛔ a part's statement is not one io");
            let double_io: Lanes = core::array::from_fn(|l| b.val(b.statement[l]));
            let (_, prog) = crate::ssa::lay(&b).expect("the part lays");
            assert_eq!(prog.nvars, shape.nvars, "⛔ the laid part is not its registered shape");
            let real_io: Lanes = core::array::from_fn(|l| b.val(prog.statement[l]));
            assert_eq!(double_io, real_io, "⛔ the double's part io is not the real prover's statement");
        }
    }

    /// ⭐ VALUES-ONLY — the simulator's span double now builds each part on [`crate::ssa::Builder::values_only`]
    /// ([`fold_builder_values`]): for every part of the fixture span and its close, its statement values are `fold_builder`'s and
    /// it refuses exactly the lies `fold_builder` refuses (each Lie kind on the first slots of three records), it records no
    /// operation, and `lay` refuses it. Prints both builds' wall (the reason for it). RED before: `fold_builder_values` did not exist
    /// and the double built every part op by op.
    /// TWO-PARTY-REVIEWED: the two sides are the real prover's builder and the double's, compared here on the same inputs.
    #[test]
    fn span_values_only_builder_is_fold_builders_statement_and_checks() {
        let first = 64 * SPAN_FIXED_RECORDS as u64;
        let bl = blocks(first);
        let mut imt = EpochImt::new();
        let g = lanes(5);
        let before = (imt.root(), imt.count());
        let f = fold_span(&g, &mut imt, &bl).expect("the span folds");
        let span = span_of(first);
        let mut modes: Vec<Mode> = (0..SPAN_FIXED_RECORDS).map(Mode::Block).collect();
        modes.push(Mode::Close);
        let (mut full_ms, mut vals_ms) = (0u128, 0u128);
        for mode in modes {
            let t = std::time::Instant::now();
            let full = fold_builder(mode, &g, &before, &f, span, None);
            full_ms += t.elapsed().as_millis();
            let t = std::time::Instant::now();
            let vals = fold_builder_values(mode, &g, &before, &f, span, None);
            vals_ms += t.elapsed().as_millis();
            assert!(full.mismatch.is_none() && vals.mismatch.is_none(), "⛔ the honest fixture part mismatched on a builder");
            let io = |b: &crate::ssa::Builder| -> Vec<Fa4> { b.statement.iter().map(|a| b.val(*a)).collect() };
            assert_eq!(io(&vals), io(&full), "⛔ {mode:?}: the values-only statement is not fold_builder's");
            // SPAN-IO-DOUBLE: the double's io is the native `part_statement`, the statement the real builder proves
            assert_eq!(part_statement(mode, &g, &before, &f, span).to_vec(), io(&full), "⛔ {mode:?}: part_statement is not the real builder's statement");
            assert!(vals.ops.is_empty() && !full.ops.is_empty(), "⛔ {mode:?}: the values-only builder recorded operations");
            assert!(crate::ssa::lay(&vals).is_err(), "⛔ {mode:?}: a values-only builder laid a program");
        }
        let mut refused = 0usize;
        for r in 0..3usize {
            for lie in [Lie::Win(r, 0), Lie::Conflict(r, 0), Lie::Dup(r, 0), Lie::BlockConflict(r, 0), Lie::Certified(r, 0), Lie::Rf(r, 0)] {
                let full = fold_builder(Mode::Block(r), &g, &before, &f, span, Some(lie.clone()));
                let vals = fold_builder_values(Mode::Block(r), &g, &before, &f, span, Some(lie.clone()));
                assert_eq!(vals.mismatch.is_some(), full.mismatch.is_some(), "⛔ {lie:?}: the values-only builder's verdict is not fold_builder's");
                refused += usize::from(full.mismatch.is_some());
            }
        }
        assert!(refused > 0, "CALIBRATION: at least one lie is refused by fold_builder, so the comparison decides something");
        eprintln!("[values-only] 17 parts: fold_builder {full_ms} ms, values-only {vals_ms} ms; {refused} of 18 lies refused by both");
    }

    /// ⭐ SPAN-WITNESS-DOUBLE — an armed fold of the fixture span states exactly what the unarmed fold states (the chain, every
    /// record, the end state, the tree after, the objects and certificate digests, the payments), every filler witness it holds is
    /// the empty placeholder (the unarmed fold's are whole paths), and the double proves the same span from either fold. Prints
    /// both folds' wall (the reason for it). RED before: the armed fold built every filler's witness (whole paths).
    /// TWO-PARTY-REVIEWED: the two sides are the real prover's fold and the double's, each on its own tree, compared on one span.
    #[test]
    #[cfg(feature = "sim-double")]
    fn span_witness_double_folds_the_same_span_with_no_filler_witness() {
        let first = 64 * SPAN_FIXED_RECORDS as u64;
        let bl = blocks(first);
        let g = lanes(5);
        let mut imt_real = EpochImt::new();
        let before = (imt_real.root(), imt_real.count());
        let t = std::time::Instant::now();
        let real = fold_span(&g, &mut imt_real, &bl).expect("the span folds unarmed");
        let real_ms = t.elapsed().as_millis();
        crate::tree_ssa::arm_sim_double(true);
        let mut imt_dbl = EpochImt::new();
        let t = std::time::Instant::now();
        let dbl = fold_span(&g, &mut imt_dbl, &bl).expect("the span folds armed");
        let dbl_ms = t.elapsed().as_millis();
        let span = span_of(first);
        use crate::tree_ssa::Kind;
        let roots: Vec<Option<(Kind, Lanes, Vec<u8>)>> = (0..SPAN_FIXED_RECORDS)
            .map(|r| {
                (record_role(real.parts[r].0, real.paths[r].is_some()) != 1 && !real.pay[r].is_empty()).then(|| {
                    let io = lanes(7_000 + r as u64);
                    (Kind::SpanClose, io, crate::tree_ssa::double_node(Kind::SpanClose, io, 0).expect("a double root"))
                })
            })
            .collect();
        let from_real = prove_span(&g, &before, &real, span, &roots);
        let from_dbl = prove_span(&g, &before, &dbl, span, &roots);
        crate::tree_ssa::arm_sim_double(false);
        assert_eq!((dbl.c_end, dbl.imt_after, dbl.s_root), (real.c_end, real.imt_after, real.s_root), "⛔ the armed fold ends elsewhere");
        assert_eq!(dbl.chain, real.chain, "⛔ the armed fold's chain differs");
        assert_eq!(dbl.records, real.records, "⛔ the armed fold's records differ");
        assert_eq!((&dbl.objs, &dbl.cert_ds, &dbl.pay), (&real.objs, &real.cert_ds, &real.pay), "⛔ the armed fold's digests or payments differ");
        assert_eq!((imt_dbl.root(), imt_dbl.count()), (imt_real.root(), imt_real.count()), "⛔ the armed fold left the tree elsewhere");
        assert_eq!(dbl.ins.len(), real.ins.len(), "⛔ the armed fold laid another number of slots");
        let placeholders = dbl.ins.iter().chain(&dbl.bins).filter(|w| w.low_path.is_empty()).count();
        let real_empty = real.ins.iter().chain(&real.bins).filter(|w| w.low_path.is_empty()).count();
        assert!(placeholders > 0 && real_empty == 0, "⛔ the armed fold built its filler witnesses ({placeholders} placeholders; the unarmed fold {real_empty})");
        assert_eq!(format!("{from_dbl:?}"), format!("{from_real:?}"), "⛔ the double proves another span from the armed fold");
        assert!(from_dbl.is_some(), "CALIBRATION: the double proves the fixture span");
        eprintln!("[span-witness-double] fold: unarmed {real_ms} ms, armed {dbl_ms} ms; {placeholders} filler witness(es) skipped");
    }

    /// ⭐ SPAN-VERIFY-DOUBLE — `span_leaves`' shape check under the simulator's double refuses exactly the shapes the real check
    /// refuses before laying (a part of more than PAY payments) and holds the shapes the real check lays, and it lays nothing: every
    /// part shape a span can name (0..=PAY+1 payments, each role, both closes) is judged armed in well under a second, where laying
    /// them costs seconds each (MEASURED 12-09: the first span of a run took 12-13 s laying every part shape once). Red before: the
    /// check was `part_program` itself on both paths, and the armed sweep laid every shape.
    /// TWO-PARTY-REVIEWED: the parties are the double's check and the real `part_program`, compared here on the same shapes.
    #[test]
    #[cfg(feature = "sim-double")]
    fn span_verify_double_refuses_the_shapes_the_real_check_refuses() {
        crate::tree_ssa::arm_sim_double(true);
        let t = std::time::Instant::now();
        let mut armed = Vec::new();
        for role in 0..=3usize {
            for n in 0..=PAY + 1 {
                armed.push(((n, role), part_shape_holds(Mode::Block(0), n, role)));
            }
        }
        let closes = (part_shape_holds(Mode::Close, 0, 0), part_shape_holds(Mode::Close, 1, 0));
        let took = t.elapsed();
        crate::tree_ssa::arm_sim_double(false);
        assert!(took.as_millis() < 500, "⛔ the armed shape check laid programs: {} shapes in {took:?}", armed.len());
        assert_eq!(closes, (true, true), "⛔ the double refused a close");
        for ((n, _), holds) in &armed {
            assert_eq!(*holds, *n <= PAY, "⛔ the double judged a part of {n} payment(s) other than the real check's refusal");
        }
        // the real check on the shapes it decides without laying (over PAY) and on one it lays (one payment, a whole block)
        assert!(!part_shape_holds(Mode::Block(0), PAY + 1, 0) && part_program(Mode::Block(0), PAY + 1, 0).is_none(), "⛔ the real check held a part over PAY");
        assert_eq!(part_shape_holds(Mode::Block(0), 1, 0), part_program(Mode::Block(0), 1, 0).is_some(), "⛔ the two checks disagree on one payment");
        assert!(part_shape_holds(Mode::Block(0), 1, 0), "CONTROL: a one-payment whole block has a program");
    }

    /// ⭐ SPAN-DOUBLE-PAR — under the double `prove_span` builds its 17 parts on the pool; the span it states is exactly the one
    /// built part by part IN ORDER on this thread (each part's builder statement, the block roots where they stand, the double
    /// merges FAN_IN at a time), and a lying part (its record's fold mismatched) still refuses the whole span. The pool's workers
    /// end disarmed as they began (the arm is per thread; a worker left armed would hand the real prover's next job the double).
    /// TWO-PARTY-REVIEWED: the parties are the parallel `prove_span` and the sequential reference built here from the same calls.
    #[test]
    fn span_double_par_the_parallel_parts_state_the_part_by_part_span() {
        use crate::tree_ssa::Kind;
        let first = 64 * SPAN_FIXED_RECORDS as u64;
        let bl = blocks(first);
        let mut imt = EpochImt::new();
        let g = lanes(5);
        let before = (imt.root(), imt.count());
        let f = fold_span(&g, &mut imt, &bl).expect("the span folds");
        let span = span_of(first);
        crate::tree_ssa::arm_sim_double(true);
        let roots: Vec<Option<(Kind, Lanes, Vec<u8>)>> = (0..SPAN_FIXED_RECORDS)
            .map(|r| {
                (record_role(f.parts[r].0, f.paths[r].is_some()) != 1 && !f.pay[r].is_empty()).then(|| {
                    let io = lanes(7_000 + r as u64);
                    (Kind::SpanClose, io, crate::tree_ssa::double_node(Kind::SpanClose, io, 0).expect("a double root"))
                })
            })
            .collect();
        assert!(roots.iter().any(Option::is_some), "PRECONDITION: the fixture has records that carry a block root");
        let got = prove_span(&g, &before, &f, span, &roots).expect("the honest span proves under the double");
        // the same span proved again (as the second node does) is the same proof: the double is a pure function of its inputs
        let again = prove_span(&g, &before, &f, span, &roots).expect("the honest span proves again under the double");
        assert_eq!(again, got, "⛔ the same span proved twice gave two proofs");
        // the reference: every part on THIS thread, in order, then the same merges
        let one = |mode: Mode, kind: Kind| {
            let b = fold_builder(mode, &g, &before, &f, span, None);
            assert!(b.mismatch.is_none(), "PRECONDITION: the honest part builds");
            let io: Lanes = core::array::from_fn(|l| b.val(b.statement[l]));
            (kind.clone(), io, crate::tree_ssa::double_node(kind, io, 0).expect("a double part"))
        };
        let mut level = Vec::new();
        for (r, root) in roots.iter().enumerate() {
            if let Some(root) = root {
                level.push(root.clone());
            }
            level.push(one(Mode::Block(r), part_kind(f.pay[r].len(), record_role(f.parts[r].0, f.paths[r].is_some()))));
        }
        level.push(one(Mode::Close, if closes_epoch(span) { Kind::SpanCloseEpoch } else { Kind::SpanClose }));
        // the verifier's side under the double (`verify_merged`, which `verify_span` calls; it builds no merge program there):
        // it accepts the parallel span over these leaves, and refuses it over one leaf whose io moved
        let leaves: Vec<(Kind, Lanes)> = level.iter().map(|x| (x.0.clone(), x.1)).collect();
        assert!(crate::tree_ssa::verify_merged(&leaves, 0, &got.root), "⛔ the double's verifier refused the honest parallel span");
        let mut moved = leaves.clone();
        moved[0].1[0] += Fa4::ONE;
        assert!(!crate::tree_ssa::verify_merged(&moved, 0, &got.root), "⛔ the double's verifier accepted a span over a moved leaf io");
        while level.len() > 1 {
            level = level
                .chunks(crate::tree_ssa::FAN_IN)
                .map(|c| {
                    let zero = [Fa4::ZERO; RATE];
                    let io = crate::tree_ssa::merge_io(&c.iter().map(|x| x.1).collect::<Vec<_>>(), &zero);
                    (Kind::Merge(c.iter().map(|x| x.0.clone()).collect()), io, crate::tree_ssa::prove_merge_nodes(c, &zero).expect("a double merge"))
                })
                .collect();
        }
        assert_eq!(got.root, level[0].2, "⛔ the parallel span is not the part-by-part span");
        // a lying root (its kind stated as another's) refuses the whole span on the parallel path too
        let mut bad = roots.clone();
        let r0 = bad.iter().position(Option::is_some).expect("a root");
        if let Some(x) = bad[r0].as_mut() {
            x.0 = Kind::SpanCloseEpoch;
        }
        assert!(prove_span(&g, &before, &f, span, &bad).is_none(), "⛔ a lying root was merged into a span");
        crate::tree_ssa::arm_sim_double(false);
        let armed_workers = rayon::broadcast(|_| crate::tree_ssa::sim_double_armed()).into_iter().filter(|a| *a).count();
        assert_eq!(armed_workers, 0, "⛔ a pool worker was left armed with the double");
    }

    #[test]
    fn u1h_b8c2b_a_record_pays_no_more_payouts_than_its_winners() {
        assert_eq!(payout_live(&[lanes(1), [Fa4::ZERO; RATE], lanes(2), lanes(3)], 2), vec![true, false, true, false], "⛔ the live set is not the first W nonzero openings");
        let first = 64 * SPAN_FIXED_RECORDS as u64;
        let mut bl = blocks(first);
        for (r, b) in bl.iter_mut().enumerate() {
            b.payouts = (0..PAY as u64).map(|i| lanes(950_000 + 100 * r as u64 + i)).collect();
        }
        bl[0].payouts[5] = [Fa4::ZERO; RATE]; // an unclaimed merge
        // natively: block 0 (every payment wins) pays its 31 claimed; block 3 (two losers, `blocks`) only its first 30 claimed
        let mut imt = EpochImt::new();
        let g = lanes(5);
        let before = (imt.root(), imt.count());
        let f = fold_span(&g, &mut imt, &bl).expect("the span folds");
        assert_eq!(f.losers[3], vec![4, 6], "⛔ the fixture's losers moved (a payout counted a loser?)");
        let live_in = |r: usize| bl[r].payouts.iter().filter(|o| f.compact[r].1.contains(&payout_leaf(o))).count();
        assert_eq!(live_in(0), PAY - 1, "⛔ block 0 did not pay exactly its claimed payouts");
        assert!(!f.compact[0].1.contains(&payout_leaf(&[Fa4::ZERO; RATE])), "⛔ a zero opening was paid");
        assert_eq!(live_in(3), PAY - 2, "⛔ block 3 paid more payouts than its winning payments");
        assert!(!f.compact[3].1.contains(&payout_leaf(&bl[3].payouts[PAY - 1])), "⛔ the last over-claimed payout was paid");
        let mut imt2 = EpochImt::new();
        let mut agree = true;
        for (r, b) in bl.iter().enumerate() {
            let (_, outs, _) = fold_block_native(&mut imt2, b).expect("the block folds");
            agree &= outs == f.compact[r].1;
        }
        assert!(agree, "⛔ the native block fold and the span fold disagree on the payouts");
        // in circuit: the honest records lay clean; a dead payout called live, and a live one called dead, are refused
        let span = span_of(first);
        for r in [0usize, 3, 5] {
            let b = fold_builder(Mode::Block(r), &g, &before, &f, span, None);
            assert!(b.mismatch.is_none(), "⛔ block {r}'s fold with payouts failed a constraint: {:?}", b.mismatch);
        }
        for (what, r, j) in [
            ("an over-claimed payout called live", 3usize, PAYOUT_AT + PAY - 1),
            ("a live payout called dead", 0, PAYOUT_AT),
            ("a zero opening's slot called live", 0, PAYOUT_AT + 5),
        ] {
            let b = fold_builder(Mode::Block(r), &g, &before, &f, span, Some(Lie::Win(r, j)));
            assert!(b.mismatch.is_some(), "⛔ the part fold accepted {what}");
        }
    }

    /// ⭐⭐ FIN-FOLD-WINDOW (lane speed5-b4, 2026-11-25) — A PAYMENT WHOSE TAG A CARRIED CERTIFICATE BINDS TO ANOTHER PAYMENT LOSES, IN
    /// CIRCUIT, AND EVERY LIE ABOUT IT IS REFUSED. The honest certified loser lays with no failed constraint (its conflict names no
    /// membership: `cc`); denying the certificate (cc off), claiming one on an honest winner (cc on), and calling the certified
    /// payment a winner each fail — the first two change the record's certified digest, which the verifier recomputes from its own
    /// window (`cert_list_digest`, in `block_fold_io` and `span_fold_io`), the third an item rule (cc ⇒ ¬w). RED before: `cc` was
    /// bound to 0, so a certified loser had no proof at all.
    #[test]
    fn fin_fold_window_a_certified_payment_loses_in_circuit_and_every_lie_about_it_is_refused() {
        let first = 64 * SPAN_FIXED_RECORDS as u64;
        let mut bl = blocks(first);
        // block 2's first payment is an honest winner in the fixture; a certificate binds its first tag to another payment
        bl[2].cert_list = vec![(bl[2].items[0].tags[0], lanes(424_242))];
        let mut imt = EpochImt::new();
        let before = (imt.root(), imt.count());
        let g = lanes(5);
        let f = fold_span(&g, &mut imt, &bl).expect("the span folds");
        assert_eq!(f.losers[2], vec![0], "⛔ the certified payment did not lose (the native loser rule)");
        // FIN-CERT-LIST: the certified payment ITSELF (its first output is the listed leaf) wins; only another spend of the tag loses
        let mut own = blocks(first);
        own[2].cert_list = vec![(own[2].items[0].tags[0], own[2].items[0].outputs[0])];
        let mut imt_own = EpochImt::new();
        let f_own = fold_span(&g, &mut imt_own, &own).expect("the span folds");
        assert!(f_own.losers[2].is_empty(), "⛔ the certified payment itself lost to its own certificate");
        let before_own = (EpochImt::new().root(), EpochImt::new().count());
        let b_own = fold_builder(Mode::Block(2), &g, &before_own, &f_own, span_of(first), None);
        assert!(b_own.mismatch.is_none(), "⛔ the certified payment winning its own listed tag failed a constraint in circuit: {:?}", b_own.mismatch);
        let b_own_lie = fold_builder(Mode::Block(2), &g, &before_own, &f_own, span_of(first), Some(Lie::Censor(2, 0)));
        assert!(b_own_lie.mismatch.is_some(), "⛔ B4: the certified payment was censored — made a loser on its own listed tag with no proven conflict");
        assert!(f.ev[2][0].cc && f.ev[2][0].c && !f.ev[2][0].w, "CALIBRATION: slot 0 of block 2 is the certified conflict");
        assert_ne!(f.cert_ds[2], cert_none_digest(), "CALIBRATION: block 2 states a certified entry");
        assert_eq!(cert_digest_of_items(&bl[2]), f.cert_ds[2], "⛔ the verifier's digest from the items is not the fold's");
        assert_eq!(cert_digest_of_items(&bl[1]), f.cert_ds[1], "⛔ an uncertified record's digest from its items is not the fold's");
        let span = span_of(first);
        for r in [1usize, 2] {
            let b = fold_builder(Mode::Block(r), &g, &before, &f, span, None);
            assert!(b.mismatch.is_none(), "⛔ block {r}'s honest fold with a certified loser failed a constraint: {:?}", b.mismatch);
        }
        let b = span_fold_builder(&g, &before, &f, span, None);
        assert!(b.mismatch.is_none(), "⛔ the honest span fold with a certified loser failed a constraint: {:?}", b.mismatch);
        for (what, r, lie) in [
            ("a certificate denied (cc off on the certified tag)", 2usize, Lie::Certified(2, 0)),
            ("a certificate claimed on an honest winner's tag", 1, Lie::Certified(1, 0)),
            ("the certified payment called a winner", 2, Lie::Win(2, 0)),
        ] {
            let bb = fold_builder(Mode::Block(r), &g, &before, &f, span, Some(lie));
            assert!(bb.mismatch.is_some(), "⛔ block {r}'s program accepted {what}");
            let bs = span_fold_builder(&g, &before, &f, span, Some(lie));
            assert!(bs.mismatch.is_some(), "⛔ the span fold accepted {what}");
        }
    }

    /// ⛔⛔ A-F173-ONE-VERDICT — A PAYMENT THE FOLD STEP REFUSED LOSES IN THE RECORD, ITS PROOF LAYS, AND EVERY LIE ABOUT IT IS
    /// REFUSED. Block 2's payment 1 is an honest winner in the fixture; the node's fold step refused its own door (`refused_pay`).
    /// The record (native, and the span fold's compact record) admits none of its tags and lays none of its outputs; the honest
    /// program lays clean; and against the node's record a prover can neither credit it (`Unrefuse`) nor refuse an honest winner
    /// (`Refuse`), nor split its refusal across its slots, nor set `rf` where no event is. RED before (each seen 2026-11-30): the
    /// native fold ignored the refusal (the payment won — the row/record split of A-F173), and with the native rule alone the
    /// circuit forced `rf = 0` below OBJ_AT, so the honest record had no proof.
    /// TWO-PARTY-REVIEWED: the two sides are the body-folding node's record (`fold_block_native` / `fold_span`'s compact record, what
    /// its `C` steps) and the prover's statement (`fold_builder`'s program over the witness), and every assertion is that they agree
    /// or that a disagreement is refused; the two-NODE side (one node's row and its peer's record after the same fold) is the real-node
    /// run owed in the audit (`pay`, `change` on the Solstice rig).
    #[test]
    fn one_verdict_a_refused_payment_loses_in_the_record_its_proof_lays_and_every_lie_is_refused() {
        let first = 64 * SPAN_FIXED_RECORDS as u64;
        let mut bl = blocks(first);
        let refused = bl[2].items[1].clone();
        bl[2].refused_pay = vec![1];
        // the native fold, one block: the refused payment is lost, its tags not admitted, its outputs no leaf
        let mut one = EpochImt::new();
        let (t2, o2, lost2) = fold_block_native(&mut one, &bl[2]).expect("the block's shape");
        assert!(lost2.contains(&1), "⛔ A-F173-ONE-VERDICT: the payment the fold step refused WON in the record");
        assert!(!refused.tags.iter().any(|t| t2.contains(t)), "⛔ a refused payment's tag entered the record");
        assert!(!refused.outputs.iter().any(|o| o2.contains(o)), "⛔ a refused payment's output is a record leaf");
        assert!(o2.contains(&bl[2].items[0].outputs[0]), "CALIBRATION: the block's other payments still lay their outputs");
        // the span fold states the same record
        let mut imt = EpochImt::new();
        let before = (imt.root(), imt.count());
        let g = lanes(5);
        let f = fold_span(&g, &mut imt, &bl).expect("the span folds");
        assert!(f.losers[2].contains(&1), "⛔ the span fold's loser list is not the native fold's");
        assert!(!refused.outputs.iter().any(|o| f.compact[2].1.contains(o)), "⛔ the span's compact record lays a refused payment's output");
        assert!(f.ev[2][4].rf && !f.ev[2][4].w, "CALIBRATION: slot 4 of block 2 is the refused payment's first event, refused and lost");
        // in circuit: the honest record with a refused payment lays clean
        let span = span_of(first);
        let honest = fold_builder(Mode::Block(2), &g, &before, &f, span, None);
        assert!(honest.mismatch.is_none(), "⛔ the honest record with a refused payment failed a constraint: {:?}", honest.mismatch);
        let honest_span = span_fold_builder(&g, &before, &f, span, None);
        assert!(honest_span.mismatch.is_none(), "⛔ the honest span with a refused payment failed a constraint: {:?}", honest_span.mismatch);
        // every lie against the node's record is refused
        for (what, lie) in [
            ("the refused payment called a winner", Lie::Unrefuse(2, 4)),
            ("an honest winner refused by rf", Lie::Refuse(2, 0)),
            ("the refusal split across the payment's slots", Lie::Rf(2, 5)),
            ("rf on a slot with no event", Lie::Rf(2, EV - 1)),
            ("rf on a payout slot", Lie::Rf(2, PAYOUT_AT)),
        ] {
            let bb = fold_builder(Mode::Block(2), &g, &before, &f, span, Some(lie));
            assert!(bb.mismatch.is_some(), "⛔ block 2's program accepted {what}");
            let bs = span_fold_builder(&g, &before, &f, span, Some(lie));
            assert!(bs.mismatch.is_some(), "⛔ the span fold accepted {what}");
        }
    }

    /// ⭐⭐ FIN-FOLD-WINDOW-SHARDS W1/W2 — A FOLLOWER ADOPTS A SPAN ONLY WITH EVERY CERTIFIED TAG ACCOUNTED FOR. A tag no spend won is
    /// proven absent from the span's resulting tree; a tag whose certified payment won is proven by the certificate's OWN first
    /// output among that record's winners' leaves. Refused: a missing proof, a won proof naming another output (a winner that is
    /// not the certified payment), an absence claimed for a tag that was spent, a path moved to another record.
    #[test]
    fn fin_fold_window_shards_a_follower_adopts_only_with_every_certified_tag_accounted_for() {
        let first = 64 * SPAN_FIXED_RECORDS as u64;
        let bl = blocks(first);
        let mut imt = EpochImt::new();
        let g = lanes(5);
        let f = fold_span(&g, &mut imt, &bl).expect("the span folds");
        // block 2's first payment won: its first tag is spent, its first output a winner's leaf
        let won_tag = bl[2].items[0].tags[0];
        let won_leaf = bl[2].items[0].outputs[0];
        let unspent = lanes(9_999_999);
        let need = vec![(won_tag, won_leaf), (unspent, lanes(8_888_888))];
        let proofs = cert_proofs_for(&f, &imt, &need).expect("the custodian proves both");
        let ls: Vec<[u32; RATE]> = f.records.iter().map(|x| u32s_of(&x.1)).collect();
        let root = imt.root();
        assert!(cert_proofs_hold(&ls, &root, &need, &proofs), "⛔ the honest proofs did not hold");
        assert!(!cert_proofs_hold(&ls, &root, &need, &proofs[..1]), "⛔ a missing proof was adopted");
        let other = vec![(won_tag, bl[2].items[1].outputs[0])];
        assert!(!cert_proofs_hold(&ls, &root, &other, &proofs), "⛔ a winner that is not the certified payment was adopted as it");
        assert!(cert_proofs_for(&f, &imt, &other).is_none(), "⛔ the custodian proved a certified tag won by another payment");
        let mut moved = proofs.clone();
        if let CertProof::Won { record, .. } = &mut moved[0] {
            *record += 1;
        }
        assert!(!cert_proofs_hold(&ls, &root, &need, &moved), "⛔ a won proof moved to another record was adopted");
        let fake_absent = vec![CertProof::Absent { tag: u32s_of(&won_tag), w: match &proofs[1] { CertProof::Absent { w, .. } => w.clone(), _ => unreachable!() } }];
        assert!(!cert_proofs_hold(&ls, &root, &need[..1], &fake_absent), "⛔ a spent tag was adopted as absent");
    }

    /// ⭐ V1-b — the span fold: first wins (the later spender of a tag loses, in the epoch and inside a block, and is named);
    /// the honest program lays with no failed constraint; every lie fails — a loser called a winner (its insert has no
    /// absence), a winner called a loser (it names no conflict), a conflict named on a winner's tag.
    #[test]
    fn v1b_the_span_fold_proves_first_wins_and_refuses_every_lie() {
        let first = 64 * SPAN_FIXED_RECORDS as u64;
        let bl = blocks(first);
        let mut imt = EpochImt::new();
        let before = (imt.root(), imt.count());
        let g = lanes(5);
        let t0 = std::time::Instant::now();
        let f = fold_span(&g, &mut imt, &bl).expect("the span folds");
        assert_eq!(f.losers[3], vec![4, 6], "⛔ the epoch double spend did not lose, or the payment reusing that LOSER's tag did not (the shard-parallel rule)");
        assert_eq!(f.losers[5], vec![7], "⛔ the in-block double spend did not lose");
        assert!(f.losers.iter().enumerate().all(|(r, l)| r == 3 || r == 5 || l.is_empty()), "⛔ an honest payment lost");
        // ⭐ SC6b (A-F132): the fold's epoch tree after the span IS the epoch tag tree of its records' admitted tags in record and
        // item order — the root the close absorbs and every carrier proves absence against
        let admitted: Vec<Lanes> = f.compact.iter().flat_map(|(t, _)| t.iter().copied()).collect();
        assert_eq!(
            crate::epoch_chain::epoch_tree(&admitted).map(|t| (t.root(), t.count())),
            Some(f.imt_after),
            "⛔ SC6b: the fold's tree is not the epoch tag tree of its records' tags"
        );
        let span = span_of(first);
        let b = span_fold_builder(&g, &before, &f, span, None);
        assert!(b.mismatch.is_none(), "⛔ the honest span fold failed a constraint: {:?}", b.mismatch);
        eprintln!("[v1b] span fold: {} builder ops, folded + laid in {:?}", b.ops.len(), t0.elapsed());
        // slot of block 3 item 4's first tag: 4 items × 4 slots before it
        let at3 = 4 * 4;
        for (what, lie) in [
            ("a loser called a winner", Lie::Win(3, at3)),
            ("a winner called a loser", Lie::Win(2, 0)),
            ("a conflict named on a winner's tag", Lie::Conflict(2, 0)),
            // ⭐ SOLSTICE V3 piece 1b: block 3 item 6's claim tag (slot 6·4 + 1) is LOSER item 4's nullifier — in the block set only
            ("a block conflict denied (an earlier occurrence called fresh)", Lie::Dup(3, 6 * 4 + 1)),
            ("a block conflict named in the epoch tree instead", Lie::BlockConflict(3, 6 * 4 + 1)),
            ("an earlier occurrence claimed on a winner's fresh tag", Lie::Dup(2, 0)),
        ] {
            let b = span_fold_builder(&g, &before, &f, span, Some(lie));
            assert!(b.mismatch.is_some(), "⛔ the span fold accepted {what}");
        }
        // ⭐ V2-c — the parts: every block's own program and the close lay honestly, and a lie in a block is refused by THAT
        // block's program (each part is a whole proof of its own piece, merged by the span proof)
        for r in 0..SPAN_FIXED_RECORDS {
            let b = fold_builder(Mode::Block(r), &g, &before, &f, span, None);
            assert!(b.mismatch.is_none(), "⛔ block {r}'s fold failed a constraint: {:?}", b.mismatch);
        }
        let bc = fold_builder(Mode::Close, &g, &before, &f, span, None);
        assert!(bc.mismatch.is_none(), "⛔ the span close failed a constraint: {:?}", bc.mismatch);
        let bl3 = fold_builder(Mode::Block(3), &g, &before, &f, span, Some(Lie::Win(3, at3)));
        assert!(bl3.mismatch.is_some(), "⛔ block 3's program accepted a loser called a winner");
        // the proof: made, verified against the node's own values, and refused for another end
        let t1 = std::time::Instant::now();
        let proof = prove_span_fold(&g, &before, &f, span).expect("the honest fold proves");
        let ds: Vec<Lanes> = f.records.iter().map(|x| x.2).collect();
        eprintln!("[v1b] span fold proof: {} bytes, proved in {:?}", proof.len(), t1.elapsed());
        // ⭐ the reach model's span term (design §9.23): what a node spends verifying one span proof it adopts, natively
        let tv = std::time::Instant::now();
        let honest = verify_span_fold(&g, &f.c_end, &before, &f.imt_after, &ds, &f.objs, &f.cert_ds, span, &proof);
        eprintln!("[v1b] span_verify_ms {}", tv.elapsed().as_millis());
        assert!(honest, "⛔ the honest span proof does not verify");
        assert!(!verify_span_fold(&g, &lanes(6), &before, &f.imt_after, &ds, &f.objs, &f.cert_ds, span, &proof), "⛔ a span proof verified for another end");
        let mut ds2 = ds.clone();
        ds2[7] = lanes(8);
        assert!(!verify_span_fold(&g, &f.c_end, &before, &f.imt_after, &ds2, &f.objs, &f.cert_ds, span, &proof), "⛔ a span proof verified for other blocks");
        // a block whose item repeats a tag inside itself has no fold (its door refuses it)
        let mut bad = bl.clone();
        bad[0].items[0].tags[1] = bad[0].items[0].tags[0];
        // and the root's io binds every payment: a block whose items are not its payments' states another D
        let mut forged = bl.clone();
        forged[2].payments[9][crate::tree_ssa::SPEND_BIND_OFFSETS.0] += Fa4::ONE;
        assert_ne!(block_root_io(&forged[2].payments, &forged[2].ledger_io, &forged[2].payouts), f.records[2].2, "⛔ the root io does not bind an output");
        assert!(fold_span(&g, &mut EpochImt::new(), &bad).is_none(), "⛔ an item repeating a tag folded");
    }

    /// TWO-PARTY-REVIEWED: the two sides are every node's native block fold (`fold_block_native`, its canon step) and the span
    /// prover's fold and program (`fold_span_why`, `fold_builder`: the witness and the constraints the span proof lays); they must
    /// give one verdict for a padded part's dummies, and the program must lay that verdict clean.
    /// ⛔ A-F192 (lane eco, 2026-12-08; docs/AF192-SPAN-NEVER-PROVES-DEEP-AUDIT-20261208.md) — A PADDED PART'S DUMMIES FOLD AND LAY
    /// CLEAN IN THE SPAN PROGRAM. MEASURED (run 26, a25044885, three rigs): every span ended "a payment's fresh tag was already in the
    /// block set". READ: SC9 pads a part with `tree_ssa::dummy_preimage` payments (node.rs, the part's chunk). Blocker 1: the
    /// block-local set started from `EpochImt::new()`, which SC9 SEEDS with the dummy's two tags (meant for the epoch tree), so the
    /// first dummy's fresh tag could not insert. Blocker 2: the program held EVERY payment to the span's epoch, and the dummy states
    /// `DUMMY_EPOCH` on purpose. Asserted: a full tied part whose last two payments are dummies folds, both dummies lose exactly as
    /// the native fold says, and the record's program lays with no failed constraint. CONTROL (red before AND after): a WINNING
    /// payment stating another epoch fails the program. RED on fd29, green after both blockers.
    #[test]
    fn af192_a_padded_parts_dummies_fold_and_lay_as_the_native_fold_says() {
        let first = 96 * SPAN_FIXED_RECORDS as u64;
        let span = span_of(first);
        let g = lanes(5);
        let d = crate::tree_ssa::dummy_preimage().expect("CALIBRATION: the dummy's leaf preimage builds").clone();
        let mut bl = blocks(first);
        let n = bl[2].payments.len();
        assert_eq!(d.len(), bl[2].payments[0].len(), "CALIBRATION: the dummy's preimage is the canon leaf's length");
        let mut pays = bl[2].payments.clone();
        pays[n - 2] = d.clone();
        pays[n - 1] = d;
        let tie = bl[2].tie.clone();
        bl[2] = BlockItems { tie, ..BlockItems::from_payments(bl[2].index, pays).expect("a padded part of one length") };
        let native = fold_block_native(&mut EpochImt::new(), &bl[2]).expect("the native fold lays the padded part").2;
        assert!(native.contains(&(n - 2)) && native.contains(&(n - 1)), "CALIBRATION: the native fold loses both dummies at their seeded tag");
        let mut imt = EpochImt::new();
        let before = (imt.root(), imt.count());
        let f = fold_span_why(&g, &mut imt, &bl);
        assert!(f.is_ok(), "⛔ A-F192 (blocker 1): a padded part's dummy did not fold its span: {:?}", f.as_ref().err());
        let f = f.expect("checked");
        assert_eq!(f.losers[2], native, "⛔ A-F192: the span fold and the native fold disagree on the padded part");
        let laid = fold_builder(Mode::Block(2), &g, &before, &f, span, None);
        assert!(laid.mismatch.is_none(), "⛔ A-F192 (blocker 2): the padded part's record failed a constraint: {:?}", laid.mismatch);
        // CONTROL: a WINNING payment (block 2's payment 0) stating another epoch is refused by the program
        let mut wrong = blocks(first);
        wrong[2].payments[0][EPOCH_AT] += Fa4::ONE;
        let mut imt_w = EpochImt::new();
        let before_w = (imt_w.root(), imt_w.count());
        let fw = fold_span(&g, &mut imt_w, &wrong).expect("CONTROL: the fold reads no epoch");
        assert!(fw.ev[2][0].w, "CALIBRATION: block 2's payment 0 wins");
        assert!(fold_builder(Mode::Block(2), &g, &before_w, &fw, span, None).mismatch.is_some(), "⛔ CONTROL: a winner stating another epoch laid clean");
    }
}
