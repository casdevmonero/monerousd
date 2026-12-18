// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ SOLSTICE V6 — RECEIVED IN ONE ROUND TRIP (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md V6).
//!
//! A payment is SETTLED when a block includes it; it is AUTHORIZED the moment the payee's own node admits it (its carriers
//! verified at that node's pool door, its tags met no spend there). The payer's wallet, right after it broadcasts, seals the
//! payment's id to the payee as a Letter (PQ-sealed to the payee's ML-KEM key, sender-authenticated by ML-DSA,
//! `crate::letter`); the payee's wallet opens it, asks ITS OWN node `/pool/verified?id=` and opens the payment's output notes
//! with its own keys (`pq::scan_note`). No third party: the only node it relies on is its own, and the receipt carries only an
//! id the network already carries. A receipt for a payment the node does not hold, or whose notes do not open to this wallet,
//! shows nothing.
//! AI RESISTANT: (a) for the payment (the pool door's proofs) and the seal (ML-KEM/ML-DSA); a forged receipt names an id that
//! either is not held or does not pay this wallet, so persuasion gains nothing.
//! SCALE: one letter a payment (the letter relay's constant cover), one read of the payee's own node.

/// The message prefix of a receipt letter.
pub const RECEIPT_PREFIX: &str = "MUSD-RCPT1:";

/// One note's bytes (`PQ_NOTE_BYTES`, the node's note payload unit).
pub const NOTE_BYTES: usize = 1153;

/// The receipt's message for a payment id.
#[must_use]
pub fn receipt_msg(txid: &[u8; 32]) -> String {
    format!("{RECEIPT_PREFIX}{}", hex::encode(txid))
}

/// The payment id a receipt names, if `msg` is one.
#[must_use]
pub fn parse_receipt(msg: &str) -> Option<[u8; 32]> {
    let h = msg.strip_prefix(RECEIPT_PREFIX)?;
    let b = hex::decode(h.trim()).ok()?;
    b.try_into().ok()
}

/// The amounts of the notes in `outputs` that open to this wallet (`scan_dk`, `note_spk`).
#[must_use]
pub fn mine(outputs: &[u8], dk: &[u8], spk: &usdmd_node::spend_frontier::Digest4) -> Vec<u64> {
    outputs.chunks_exact(NOTE_BYTES).filter_map(|n| crate::pq::scan_note(n, dk, spk)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A receipt round-trips its id, and anything else is not a receipt.
    #[test]
    fn v6_a_receipt_names_its_payment_and_nothing_else_reads_as_one() {
        let id = [7u8; 32];
        assert_eq!(parse_receipt(&receipt_msg(&id)), Some(id));
        assert_eq!(parse_receipt("hello"), None);
        assert_eq!(parse_receipt(&format!("{RECEIPT_PREFIX}zz")), None);
        assert_eq!(parse_receipt(&format!("{RECEIPT_PREFIX}{}", hex::encode([1u8; 31]))), None);
    }
}
