// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐⭐ SOLSTICE FIN-ROSTER-CARRIED, piece 2 (docs/LIVE-FOLD-WEDGE-DEEP-AUDIT-20261125.md "FIN-NEVER-STALLS") — A ROSTER ATTESTATION:
//! a finality seat's signature over the NEXT epoch's roster digest as its own fold derived it (`ValidatorSet::roster_at`,
//! `roster_digest`). One a seat an epoch, riding a block's bond lane beside the votes (`Class::RosterAttest`). When attestations of
//! ≥ 2/3 of epoch e's roster weight name one digest for epoch e + 1, that roster is CERTIFIED: a node then judges the levels of
//! epoch e + 1 from the certificate chain alone, never from its fold's position.
//! New-door checklist (§9.6): (1) no PoW — it rides a block that carries its own; (2) the object's ML-DSA-65 signature over
//! `roster_attest_msg(epoch, digest)` is verified from its own bytes ([`is_authorised`]); (3) it moves no value; (4) a replay is one
//! more copy of the same (seat, epoch) row, counted once; a second DIFFERENT digest by one seat for one epoch is equivocation-class
//! and counted for neither; (5) bounded: one fixed-width object, the tally holds two epochs × the roster; (6) parity with the vote
//! door: the same key widths, the same exact decode, the same verifier; (7) SCALE: one object a seat an epoch — FIN-COMMITTEE makes
//! the signers a committee of fixed size; (8) AI RESISTANT (a)-backed: a lying roster needs 2/3 of the attesting weight to sign one
//! false digest, and an honest signer signs only the digest its own fold derived (Bybit 2025). The all-zero digest is no roster's
//! digest and is refused at decode and at the tally. PQ: ML-DSA-65, blake3.

use crate::chain_object::{decode_exact, Class};
use crate::finality_vote_tx::{ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};
use crate::pqauth::PqVerifier;

/// The cap on one attestation's payload: a key, a signature, an epoch and a digest with postcard's length prefixes.
pub const ROSTER_ATTEST_WIRE_MAX: usize = ML_DSA_65_PK_LEN + ML_DSA_65_SIG_LEN + 64;

/// One seat's attestation of epoch `epoch`'s roster digest.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RosterAttest {
    pub pubkey: Vec<u8>,
    pub epoch: u64,
    pub digest: [u8; 32],
    pub sig: Vec<u8>,
}

/// The domain-separated message a roster attestation signs, on THIS network (`pqauth::node_statement`).
#[must_use]
pub fn roster_attest_msg(epoch: u64, digest: &[u8; 32]) -> Vec<u8> {
    let mut m = crate::pqauth::node_statement(b"musdm.finality.roster.v1");
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(digest);
    m
}

fn well_formed(a: &RosterAttest) -> bool {
    a.pubkey.len() == ML_DSA_65_PK_LEN && a.sig.len() == ML_DSA_65_SIG_LEN && a.digest != [0u8; 32]
}

/// Frame an attestation as a `Class::RosterAttest` object. `None` for one no honest seat signs (wrong widths, a zero digest).
#[must_use]
pub fn wire(a: &RosterAttest) -> Option<Vec<u8>> {
    if !well_formed(a) {
        return None;
    }
    let payload = postcard::to_allocvec(a).ok()?;
    (payload.len() <= ROSTER_ATTEST_WIRE_MAX).then(|| crate::chain_object::frame(Class::RosterAttest, &payload))
}

/// Strict decode: one encoding, exact ML-DSA-65 widths, a nonzero digest, under the cap.
#[must_use]
pub fn decode(payload: &[u8]) -> Option<RosterAttest> {
    if payload.len() > ROSTER_ATTEST_WIRE_MAX {
        return None;
    }
    decode_exact::<RosterAttest>(payload).filter(well_formed)
}

/// `Some(seat id)` iff the signature is the key-holder's over `(epoch, digest)`; the id is `H(pubkey)`, recomputed here.
#[must_use]
pub fn is_authorised(a: &RosterAttest, v: &dyn PqVerifier) -> Option<[u8; 32]> {
    (well_formed(a) && v.verify(&a.pubkey, &roster_attest_msg(a.epoch, &a.digest), &a.sig)).then(|| crate::pqauth::pubkey_id(&a.pubkey))
}

/// ⭐⭐ THE CERTIFYING TALLY of roster attestations (two epochs held at most): each seat's digest for an epoch, counted once; a seat
/// that signs two digests for one epoch counts for neither (equivocation-class). [`Self::certified`] is the digest ≥ 2/3 of the
/// attesting roster's weight named, if any.
/// O1-FOOTPRINT-REVIEWED: two epochs × the roster, a constant of the bonded set (FIN-COMMITTEE makes it a committee's).
#[derive(Clone, Debug, Default)]
pub struct RosterTally {
    seen: std::collections::BTreeMap<(u64, [u8; 32]), [u8; 32]>,
    double: std::collections::BTreeSet<(u64, [u8; 32])>,
}

impl RosterTally {
    /// Count seat `id`'s attestation of `digest` for `epoch` (a zero digest is refused). Keeps only `epoch` and `epoch − 1`.
    pub fn note(&mut self, id: [u8; 32], epoch: u64, digest: [u8; 32]) {
        if digest == [0u8; 32] {
            return;
        }
        match self.seen.get(&(epoch, id)) {
            Some(d) if *d != digest => {
                self.double.insert((epoch, id));
            }
            Some(_) => {}
            None => {
                self.seen.insert((epoch, id), digest);
            }
        }
        let floor = epoch.saturating_sub(1);
        self.seen.retain(|(e, _), _| *e >= floor);
        self.double.retain(|(e, _)| *e >= floor);
    }

    /// The digest attested by ≥ 2/3 of `roster`'s weight for `epoch`, or `None`.
    #[must_use]
    pub fn certified(&self, epoch: u64, roster: &[([u8; 32], u128)]) -> Option<[u8; 32]> {
        let total: u128 = roster.iter().map(|(_, w)| *w).sum();
        let mut by: std::collections::BTreeMap<[u8; 32], u128> = std::collections::BTreeMap::new();
        for (id, w) in roster {
            if self.double.contains(&(epoch, *id)) {
                continue;
            }
            if let Some(d) = self.seen.get(&(epoch, *id)) {
                *by.entry(*d).or_default() += *w;
            }
        }
        by.into_iter().find(|(_, w)| crate::quorum_math::two_thirds_met(*w, total)).map(|(d, _)| d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐⭐ FIN-ROSTER-CARRIED PIN (piece 2) — A ROSTER IS CERTIFIED BY 2/3 OF THE ATTESTING WEIGHT AND BY NOTHING LESS: two of three
    /// equal seats naming one digest certify it; one does not; a seat naming two digests counts for neither; a seat outside the
    /// roster counts nothing; a zero digest is refused; an attestation decodes exactly and a wrong key width does not frame.
    #[test]
    fn fin_roster_a_roster_is_certified_by_two_thirds_and_nothing_less() {
        let (a, b, c, x) = ([1u8; 32], [2u8; 32], [3u8; 32], [9u8; 32]);
        let roster = vec![(a, 1), (b, 1), (c, 1)];
        let (r, other) = ([7u8; 32], [8u8; 32]);
        let mut t = RosterTally::default();
        t.note(a, 5, r);
        assert_eq!(t.certified(5, &roster), None, "⛔ one seat in three certified a roster");
        t.note(b, 5, r);
        assert_eq!(t.certified(5, &roster), Some(r), "⛔ two seats in three did not certify");
        let mut eq = RosterTally::default();
        eq.note(a, 5, r);
        eq.note(b, 5, r);
        eq.note(b, 5, other);
        assert_eq!(eq.certified(5, &roster), None, "⛔ a seat that signed two digests still counted");
        let mut out = RosterTally::default();
        out.note(x, 5, r);
        out.note(a, 5, r);
        assert_eq!(out.certified(5, &roster), None, "⛔ a seat outside the roster counted");
        let mut z = RosterTally::default();
        for s in [a, b, c] {
            z.note(s, 5, [0u8; 32]);
        }
        assert_eq!(z.certified(5, &roster), None, "⛔ a zero digest was certified");
        let att = RosterAttest { pubkey: vec![0u8; ML_DSA_65_PK_LEN], epoch: 5, digest: r, sig: vec![0u8; ML_DSA_65_SIG_LEN] };
        let framed = wire(&att).expect("an honest-width attestation frames");
        let (cls, payload) = crate::chain_object::unframe(&framed).expect("framed");
        assert_eq!(cls, Class::RosterAttest);
        assert_eq!(decode(payload), Some(att.clone()), "⛔ the attestation did not decode exactly");
        assert!(wire(&RosterAttest { pubkey: vec![0u8; 10], ..att.clone() }).is_none(), "⛔ a wrong key width framed");
        assert!(wire(&RosterAttest { digest: [0u8; 32], ..att }).is_none(), "⛔ a zero digest framed");
    }
}
