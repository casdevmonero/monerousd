// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ V8 PROVER MARKET PIECE 3 — ONE MERGE PROVER'S PAYOUT (docs/PROVER-PAYOUT-DEEP-AUDIT-20261123.md,
//! docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md §9.7, §9.10).
//!
//! Every two-child merge of a block's proof tree (`usdm_agg::tree_ssa::paid_merges`: exactly n for a block of n payments) is paid
//! one `peg_arith::PROVING_SHARE_ATOMIC` from the prover pool, which the fold credited one share a spend (7b2f5c93). The merge's
//! prover names its payout by the note's PUBLIC OPENING `o`, and the merge's io absorbs `o` (`tree_ssa::merge_io`), so the block's
//! root proves exactly these openings: a producer that replaces a holder's payout with its own must re-prove the subtree — and
//! then it did the work the share is for (the market's own rule; under MAXIMUM GREED a replaced payout gains nothing the
//! replacer did not earn in cores).
//!
//! The object is the miner payout's public-opening shape (ZIP-213's shielded coinbase, `miner_payout_tx`): every node recomputes
//! `cm = asset_note_cm(PROVING_SHARE_ATOMIC, USDm, o)` from the object's own opening; the note spends only with its owner's
//! `(ask, nk)` (DB-395). A block carries one object a paid merge, in LEVEL ORDER; the block door recomputes the root's io from
//! exactly those openings (`Node::solstice_root_proves`). §9.6:
//! 1 work — it rides a block whose grind the door checked; 2 proof — the commitment is recomputed from public data and the
//! opening is bound by the root proof every node verifies; 3 value — the fold pays `PROVING_SHARE_ATOMIC` from the prover pool,
//! never more than it holds (`PegLedger::pay_prover_payout`); 4 replay — `payout_nf(cm)` rides the lane and the spent set refuses a
//! copy; 5 bounded work — one note, one Poseidon2 evaluation a paid merge, n a block (one a payment); 6 parity with
//! `Class::MinerPayout` — the same door shape and fields; 7 scale — one object a payment; 8 AI RESISTANT (a) for the payee and
//! the amount (the root proof and a recomputation), (b) the pool's conservation every block.
//! SIZE (arithmetic): one sealed note a paid merge = one a payment, 1,153 B (`cover::PQ_NOTE_BYTES`, as every output note), carried
//! by custody rows like any output (V5): a constant a payment; no term grows with height, blocks or the node count.

use crate::hash::Hash32;
use serde::{Deserialize, Serialize};

/// One paid merge's payout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProverPayoutTx {
    /// O1-FOOTPRINT-REVIEWED: bounded by protocol constant — ONE note, `cover::PQ_NOTE_BYTES` whole or
    /// `chain_object::NOTE_REF_BYTES` in carriage form (decode refuses any other width).
    pub note: Vec<u8>,
    /// The note's PUBLIC opening `o = P(spk ‖ s)` (canonical 32-byte digest form) — what the merge's io absorbs.
    pub opening: [u8; 32],
    /// The note's owner as an OLI clue under the prover's reward locator key (the `"sat"` domain).
    /// O1-FOOTPRINT-REVIEWED: bounded by protocol constant `peg_in_tx::OWNER_CLUE_MAX` — decode refuses wider.
    pub owner_clue: Vec<u8>,
}

/// The payout's one-time id: the spent set refuses a second object naming the same note.
#[must_use]
pub fn payout_nf(note_cm: &[u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(32 + 32);
    pre.extend_from_slice(b"MONEROUSD-PROVER-PAYOUT-NF-v1");
    pre.extend_from_slice(note_cm);
    crate::cover::canonical_tag_of_hash(Hash32::hash(&pre).as_bytes())
}

impl ProverPayoutTx {
    /// The canonical bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        crate::fixed::encode_plain(self)
    }

    /// Refuses rather than guesses: a wrong-width note, an empty or oversized clue, a non-canonical opening.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<ProverPayoutTx> {
        let p: ProverPayoutTx = crate::chain_object::decode_exact(bytes)?;
        let width_ok = p.note.len() == crate::cover::PQ_NOTE_BYTES || p.note.len() == crate::faucet::PAIR_NOTE_BYTES || p.note.len() == crate::chain_object::NOTE_REF_BYTES;
        if !width_ok
            || p.owner_clue.is_empty()
            || p.owner_clue.len() > crate::peg_in_tx::OWNER_CLUE_MAX
            || crate::spend_frontier::cm_bytes_to_root(&p.opening).is_none()
        {
            return None;
        }
        Some(p)
    }

    /// The framed chain object.
    #[must_use]
    pub fn to_object(&self) -> Vec<u8> {
        crate::chain_object::frame(crate::chain_object::Class::ProverPayout, &self.encode())
    }

    /// The note's commitment bytes (the canonical 32-byte prefix every note carries).
    #[must_use]
    pub fn note_cm(&self) -> Option<[u8; 32]> {
        self.note.get(..32)?.try_into().ok()
    }

    /// The opening as the 8 lanes a merge's io absorbs.
    #[must_use]
    pub fn opening_lanes(&self) -> Option<[usdm_decider::hiding_decider::Fa4; 8]> {
        let o = crate::spend_frontier::cm_bytes_to_root(&self.opening)?;
        Some(o.map(<usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::from_u64))
    }

    /// The amount gate, by RECOMPUTATION: the note's commitment must be `asset_note_cm(PROVING_SHARE_ATOMIC, USDm, o)` for the
    /// object's own public opening — a note opening to more, to another asset or under another owner is refused, at admission
    /// and at the fold, on every node alike.
    #[must_use]
    pub fn credit_is_authorised(&self) -> bool {
        let (Some(cm), Some(o)) =
            (crate::spend_frontier::note_cm_of(&self.note), crate::spend_frontier::cm_bytes_to_root(&self.opening))
        else {
            return false;
        };
        usdm_decider::whir_rec_block::asset_note_cm(
            crate::peg_arith::PROVING_SHARE_ATOMIC,
            usdm_decider::whir_rec_block::USDM_ASSET_TAG,
            o,
        ) == cm
    }

    /// A paid merge's payout SEALED to the operator wallet's scan and spend keys, filed under the reward locator's `index`
    /// (the wallet's `"sat"` sweep finds it, as a miner payout). `seal_seed` is `None` in production (OS entropy).
    #[must_use]
    pub fn seal(recipient: &crate::satoshi::RewardRecipient, index: u64, seal_seed: Option<[u8; 32]>) -> Option<ProverPayoutTx> {
        let (note, opening) = crate::satoshi::seal_reward_note(recipient, index, crate::peg_arith::PROVING_SHARE_ATOMIC, usdm_decider::whir_rec_block::USDM_ASSET_TAG, seal_seed)?;
        let p = ProverPayoutTx {
            note,
            opening: crate::spend_frontier::leaf_to_cm_bytes(opening),
            owner_clue: crate::satoshi::reward_clue(&recipient.sat_loc_sk, index),
        };
        p.credit_is_authorised().then_some(p)
    }
}

/// The openings of a block's prover payout objects, in carried order — the level-order payout list its root's io absorbs. `None`
/// when an object of the class does not decode (the block door then refuses the block).
#[must_use]
pub fn payout_openings(objects: &[Vec<u8>]) -> Option<Vec<[usdm_decider::hiding_decider::Fa4; 8]>> {
    let mut out = Vec::new();
    for blob in objects {
        if let Some((crate::chain_object::Class::ProverPayout, payload)) = crate::chain_object::unframe(blob) {
            out.push(ProverPayoutTx::decode(payload)?.opening_lanes()?);
        }
    }
    Some(out)
}
