// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! ⭐⭐ BRIDGE-COVER COVER-SYSTEM — `Class::VaultCover`: A CUSTODY VAULT PROVES, ONCE A PAYOUT QUARTER, THAT ITS BONDS COVER WHAT
//! IT STANDS BEHIND (docs/BRIDGE-COVER-DEEP-AUDIT-20261202.md).
//!
//! The 2× bond-to-TVL rule cannot read a total: every vault's ledgers are hidden commitments. What every node CAN check is a
//! proof, over a vault's own current pairs, that its two bridge totals added stand under its public authority (its members'
//! forfeit, valued at the repayment floor and divided by the cover multiple M) — the ride a vault's own deposits already
//! carry (`peg::VaultRide`). This object carries that ride for a quarter in which the vault took no deposit on its own word,
//! so the chain knows, every quarter, whether every vault's bonds cover it (`PegLedger::check_vault_cover`). A quarter in
//! which one did not closes SHORT and moves fee income to the bonders until it holds again (`PegLedger::cover_roll`,
//! `peg_arith::cover_shift`).
//!
//! The object: the open quarter it proves for, and the ride (the sum proof and the bound proof, `VaultRide::decode`'s own
//! bounds). No signature: the statement is a proof, and only a holder of the vault's openings (its custodians) can make one.
//! No note: it mints, moves and burns nothing.
//! BORROWED: THORChain's per-vault security check (each Asgard vault's bond against the value it holds) and its incentive
//! pendulum; the deposit door's ride (`PegLedger::vault_ride_holds`), unchanged.
//! SCALE: one object a vault a quarter — its bytes are the ride's two proofs (about 330 KB measured on the deposit's ride),
//! whatever the bonded set, the deposits or the height; vaults grow one per sixteen bonded custodians.
//! AI RESISTANT: (a) only — a ride over pairs the vault does not stand on, or against an authority priced at another SAT
//! price, fails its own verify at the door; a persuasive message gains nothing (no signature is read).

use crate::chain_object::{decode_exact, frame, Class};
use serde::{Deserialize, Serialize};

/// The EXACT payload type this class's bytes deserialize to: the open quarter it proves for, and the ride's bytes
/// (`VaultRide::encode`, a bound proof — never the whole set's empty bytes).
pub type VaultCoverPayload = (u64, Vec<u8>);

/// A cover as its parts: what the door reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultCover {
    pub period: u64,
    pub ride: crate::peg::VaultRide,
}

impl VaultCover {
    /// The canonical payload bytes (unframed). An encode failure yields EMPTY bytes, which no reader decodes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(&(self.period, self.ride.encode())).unwrap_or_default()
    }

    /// The ONE wire encoding: the canonical payload framed under its own class.
    #[must_use]
    pub fn wire(&self) -> Vec<u8> {
        frame(Class::VaultCover, &self.encode())
    }

    /// Wrap this object as the transaction that carries it into a block — the publisher shape every note-less object uses
    /// (`vault_merge_tx::VaultMerge::as_pq_tx`): every note, nullifier and witness list empty, which is what
    /// `chain_object::wrapper_binds_object` requires for a class that names no note; the stamp ground as a real submit grinds it.
    #[must_use]
    pub fn as_pq_tx(&self, stamp_bits: u32) -> crate::mempool::PqTx {
        let blob = self.wire();
        let mut tx = crate::mempool::PqTx {
            fee_cm: [0u8; 32],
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
}

/// THE ONE DECODE, and the one place this class's bounds live: strict full consumption, and a ride that is a bound proof
/// (`VaultRide::decode`: the vault inside the index bound, both proofs present and each inside the decider's proof bound).
#[must_use]
pub fn decode(payload: &[u8]) -> Option<VaultCover> {
    let (period, ride) = decode_exact::<VaultCoverPayload>(payload)?;
    let ride = crate::peg::VaultRide::decode(&ride).filter(crate::peg::VaultRide::by_vault)?;
    Some(VaultCover { period, ride })
}

/// What applying a block-carried cover did on this node.
#[derive(Debug, PartialEq, Eq)]
pub enum CoverApply {
    /// The blob is not a cover (another class, or out of bounds): nothing was touched.
    NotCover,
    /// The door applied it: the vault is marked covered for the open quarter.
    Covered,
    /// The door refused it: nothing was touched.
    Refused(crate::peg::PegOutcome),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_object::unframe;

    fn ride(vault: u32) -> crate::peg::VaultRide {
        crate::peg::VaultRide { vault, sum_commit: Default::default(), sum: vec![3u8; 8], bound: vec![4u8; 8] }
    }

    /// The codec alone: one encoding round-trips under its own class, and every out-of-bounds shape is refused at the decode
    /// (the door behind it is pinned in `peg::tests::bridge_cover_a_vault_proves_its_cover_each_quarter…`).
    // TWO-PARTY-REVIEWED: a codec bound has one endpoint by nature; the door's two parties are in the peg pin named above.
    #[test]
    fn a_cover_has_one_encoding_and_every_out_of_bounds_shape_is_refused_at_the_decode() {
        let c = VaultCover { period: 7, ride: ride(1) };
        let wire_bytes = c.wire();
        let (class, payload) = unframe(&wire_bytes).expect("framed");
        assert_eq!(class, Class::VaultCover, "it frames under its own class");
        assert_eq!(decode(payload), Some(c.clone()), "the cover round-trips");
        let mut trailing = payload.to_vec();
        trailing.push(0);
        assert_eq!(decode(&trailing), None, "⛔ trailing bytes were read");
        let whole = postcard::to_stdvec(&(7u64, crate::peg::VaultRide::of(1).encode())).expect("encodes");
        assert_eq!(decode(&whole), None, "⛔ a cover with no proofs (the whole set's ride) decoded");
        let empty = postcard::to_stdvec(&(7u64, Vec::<u8>::new())).expect("encodes");
        assert_eq!(decode(&empty), None, "⛔ a cover with empty ride bytes (vault 0 under the whole set) decoded");
        let mut far = ride(1);
        far.vault = crate::peg::VAULT_INDEX_MAX + 1;
        let far_bytes = postcard::to_stdvec(&(7u64, postcard::to_stdvec(&far).expect("encodes"))).expect("encodes");
        assert_eq!(decode(&far_bytes), None, "⛔ a vault past the index bound decoded");
        let mut big = ride(1);
        big.bound = vec![0u8; crate::solvency::SolvencyProof::MAX_PROOF_BYTES + 1];
        let big_bytes = postcard::to_stdvec(&(7u64, postcard::to_stdvec(&big).expect("encodes"))).expect("encodes");
        assert_eq!(decode(&big_bytes), None, "⛔ a proof past the decider's bound decoded");
        let tx = c.as_pq_tx(0);
        assert!(tx.nullifiers.is_empty() && tx.output_notes.is_empty(), "a cover carries no note and no nullifier");
        assert_eq!(tx.blob, wire_bytes, "the carried blob is the one wire encoding");
    }
}
