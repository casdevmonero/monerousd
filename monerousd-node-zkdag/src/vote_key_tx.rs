// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ CERT-SETTLE-HASHSIG RL1 (docs/ROUND-LOCK-WIRING-DEEP-AUDIT-20261128.md) — A SEAT'S LOCK VOTE KEY, DELEGATED ON THE CHAIN: the seat's
//! ML-DSA-65 identity key signs the hash-based vote key (`usdm_decider::vote_sig::VotePk`) it generated from its own secret, and the
//! delegation rides a block's bond lane (`Class::VoteKey`) like a roster attestation. Applied in `apply_bond_set` on every node from the
//! same bytes, it registers the key in the validator set (`ValidatorSet::register_vote_key`), journaled with the seat; a later
//! delegation by the same seat replaces it (a rotation). A round lock (`vote_sig::RoundLock`) then verifies against the registered key,
//! so a lock's voter is still its bonded identity while its proof is hash-only (a spend proof can carry it, CERT-SETTLE read 4).
//! New-door checklist (§9.6): (1) no PoW — it rides a block that carries its own; (2) its ML-DSA-65 signature over
//! `vote_key_msg(vote_pk)` is verified from its own bytes ([`is_authorised`]); (3) it moves no value; (4) a replay re-registers the same
//! key (idempotent); an older delegation re-carried after a rotation would put the old key back, so the message names the key's
//! generation `serial` and the set keeps the highest (`ValidatorSet::register_vote_key` refuses a lower one); (5) bounded:
//! one fixed-width object, one entry a seat; (6) parity with the roster attestation's door: the same key widths, the same exact decode,
//! the same verifier; (7) SCALE: one object a seat a key lifetime (≥ 3.9 days of rounds), constant per seat; (8) AI RESISTANT (a)-backed:
//! a forged delegation needs the seat's ML-DSA key; a persuaded node registers nothing it did not verify.
//! PQ: ML-DSA-65 over the delegation, Poseidon2 inside the vote key. PRIVACY: a seat's public vote key, published once a lifetime.

use crate::chain_object::{decode_exact, Class};
use crate::finality_vote_tx::{ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};
use crate::pqauth::PqVerifier;

/// The cap on one delegation's payload: a key, a signature, a serial and the vote key with postcard's length prefixes.
pub const VOTE_KEY_WIRE_MAX: usize = ML_DSA_65_PK_LEN + ML_DSA_65_SIG_LEN + crate::validator::VOTE_KEY_BYTES_MAX + 32;

/// One seat's delegation of its lock vote key.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VoteKeyDelegation {
    pub pubkey: Vec<u8>,
    /// The key's generation (the seat's own counter, one a rotation): the set keeps the highest it has seen for a seat.
    pub serial: u64,
    /// `usdm_decider::vote_sig::VotePk`, postcard (`validator::decode_vote_pk`).
    pub vote_pk: Vec<u8>,
    pub sig: Vec<u8>,
}

/// The domain-separated message a delegation signs, on THIS network (`pqauth::node_statement`).
#[must_use]
pub fn vote_key_msg(serial: u64, vote_pk: &[u8]) -> Vec<u8> {
    let mut m = crate::pqauth::node_statement(b"musdm.lock.votekey.v1");
    m.extend_from_slice(&serial.to_le_bytes());
    m.extend_from_slice(&(vote_pk.len() as u16).to_le_bytes());
    m.extend_from_slice(vote_pk);
    m
}

fn well_formed(d: &VoteKeyDelegation) -> bool {
    d.pubkey.len() == ML_DSA_65_PK_LEN
        && d.sig.len() == ML_DSA_65_SIG_LEN
        && d.vote_pk.len() <= crate::validator::VOTE_KEY_BYTES_MAX
        && crate::validator::decode_vote_pk(&d.vote_pk).is_some()
}

/// Frame a delegation as a `Class::VoteKey` object. `None` for one no honest seat signs (wrong widths, a vote key that does not decode).
#[must_use]
pub fn wire(d: &VoteKeyDelegation) -> Option<Vec<u8>> {
    if !well_formed(d) {
        return None;
    }
    let payload = postcard::to_allocvec(d).ok()?;
    (payload.len() <= VOTE_KEY_WIRE_MAX).then(|| crate::chain_object::frame(Class::VoteKey, &payload))
}

/// Strict decode: one encoding, exact ML-DSA-65 widths, a vote key that decodes, under the cap.
#[must_use]
pub fn decode(payload: &[u8]) -> Option<VoteKeyDelegation> {
    if payload.len() > VOTE_KEY_WIRE_MAX {
        return None;
    }
    decode_exact::<VoteKeyDelegation>(payload).filter(well_formed)
}

/// `Some(seat id)` iff the signature is the key-holder's over `(serial, vote_pk)`; the id is `H(pubkey)`, recomputed here.
#[must_use]
pub fn is_authorised(d: &VoteKeyDelegation, v: &dyn PqVerifier) -> Option<[u8; 32]> {
    (well_formed(d) && v.verify(&d.pubkey, &vote_key_msg(d.serial, &d.vote_pk), &d.sig)).then(|| crate::pqauth::pubkey_id(&d.pubkey))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vote_pk() -> Vec<u8> {
        let key = usdm_decider::vote_sig::VoteKey::generate([3; 32], 2).expect("a small vote key");
        postcard::to_allocvec(&key.public()).expect("encodes")
    }

    /// ⭐ RL1 PIN — A DELEGATION FRAMES AND DECODES EXACTLY, AND A MALFORMED ONE NEVER DOES: an honest-width delegation of a real vote key
    /// frames as `Class::VoteKey` and decodes to itself; a wrong key width, a wrong signature width, a vote key that does not decode and
    /// trailing bytes are each refused; the signed message names the serial and the key (another serial or key is another message).
    #[test]
    fn rl1_a_vote_key_delegation_decodes_exactly_and_a_malformed_one_never_does() {
        let d = VoteKeyDelegation { pubkey: vec![0u8; ML_DSA_65_PK_LEN], serial: 1, vote_pk: vote_pk(), sig: vec![0u8; ML_DSA_65_SIG_LEN] };
        let framed = wire(&d).expect("an honest-width delegation frames");
        let (cls, payload) = crate::chain_object::unframe(&framed).expect("framed");
        assert_eq!(cls, Class::VoteKey);
        assert_eq!(decode(payload), Some(d.clone()), "⛔ the delegation did not decode exactly");
        assert!(wire(&VoteKeyDelegation { pubkey: vec![0u8; 10], ..d.clone() }).is_none(), "⛔ a wrong key width framed");
        assert!(wire(&VoteKeyDelegation { sig: vec![0u8; 10], ..d.clone() }).is_none(), "⛔ a wrong signature width framed");
        assert!(wire(&VoteKeyDelegation { vote_pk: vec![1, 2, 3], ..d.clone() }).is_none(), "⛔ a vote key that does not decode framed");
        let mut trailing = payload.to_vec();
        trailing.push(0);
        assert!(decode(&trailing).is_none(), "⛔ trailing bytes decoded");
        assert_ne!(vote_key_msg(1, &d.vote_pk), vote_key_msg(2, &d.vote_pk), "⛔ the serial is not in the signed message");
        let mut other = d.vote_pk.clone();
        other[3] ^= 1;
        assert_ne!(vote_key_msg(1, &d.vote_pk), vote_key_msg(1, &other), "⛔ the key is not in the signed message");
    }
}
