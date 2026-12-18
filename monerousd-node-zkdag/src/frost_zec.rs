// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ B5-ENGINE — THE THRESHOLD ENGINE FOR THE ZCASH VAULT (docs/ZCASH-HOLD-AND-BRIDGE-DEEP-AUDIT-20261128.md B5, Z6;
//! docs/BRIDGE-MORE-COINS-SPEC-20261110.md §3.3).
//!
//! WHAT THIS IS. The vault on Zcash is a shielded ORCHARD address whose spend authority `ak` is a FROST threshold key over Pallas
//! (RedPallas, ZIP-312: re-randomized FROST, the construction Zcash's own threshold wallets use). Zcash's transparent multisig is
//! refused (it admits at most 15 keys and is public). This module is the engine every custodian runs for it, as arithmetic over the
//! Zcash Foundation's crates (`reddsa` 0.5.2's `frost::redpallas` over `frost-rerandomized` 3.0.0): dealerless key generation
//! (Pedersen DKG with proofs of knowledge, three parts), two-round signing and aggregation. It reads no chain, holds no key at rest
//! and moves no value; the lane that drives it carries its packages, exactly as `frost_sol` for the Solana vault.
//!
//! ORCHARD'S RANDOMIZER IS THE SPEND'S `alpha`. An Orchard spend is authorized under `rk = ak + [alpha]G`, with `alpha` chosen per
//! spend by whoever builds the transaction (ZIP 244 / the PCZT's `alpha` field); the shares sign for `rk` by re-randomization
//! (`sign_share` / `aggregate` take `alpha`). Each custodian rebuilds the payout's PCZT from its own book before it signs, so it
//! signs only a sighash its own node derived (AI RESISTANT: never a message handed to it). Deposit addresses are DIVERSIFIED
//! Orchard addresses of the one vault key (one per deposit tag, row B5-FVK): diversification never touches `ak`, so no per-deposit
//! key exists here (the Solana engine's deposit tweak has no Zcash twin).
//!
//! ORCHARD'S `ak` RULE, BY THE CRATE. Orchard requires `ak`'s encoding to have ỹ = 0; the ciphersuite's own `post_dkg` hook negates
//! every share and the group key when the generated key has odd y (`reddsa::frost::redpallas::keys::EvenY`), so every key this
//! engine generates is a valid `ak` (the pin asserts the bit).
//!
//! SHARES IN PROPORTION TO BOND, BY CONSTRUCTION: the vault's FROST participants are its SLOTS (`frost_sol::SLOTS`, the Bitcoin
//! leaf's slot rule), threshold two thirds of them, so the threshold is two thirds of BOND, not of heads.
//! §9.6 / SAFE AT SCALE: one vault's set is at most sixty identifiers whatever the number of nodes that bond (more nodes are more
//! vaults); key generation is two rounds of at most sixty packages, signing two rounds of at most sixty commitments and shares:
//! constants of the vault's size, never of the bonded set or height.
//! STATE: this module persists nothing. One key generation holds at most SLOTS × SLOTS = 3,600 round-2 packages in memory (about
//! 100 B each, 360 KB) and drops them when it ends; one signing holds at most 60 commitments and 60 shares: f(fixed constants), the
//! vault's sixty slots, no history term (the same bound as `frost_sol`).
//! AI RESISTANT: (c) keys, as a THRESHOLD and never one: below threshold nothing is signed (`aggregate` refuses), each share is
//! verified against its slot's public share, and a lying participant in key generation is caught by the proofs of knowledge and the
//! commitments (`part2` / `part3` refuse).
//! CLASSICAL-BRIDGE-ENDPOINT: RedPallas is Zcash's own spend-authorization signature, the foreign chain's endpoint; nothing of the
//! MonerousD base layer rests on it. Every line that names the curve is marked so it stays greppable.

use std::collections::BTreeMap;

use reddsa_frost::frost::redpallas as frost; // CLASSICAL-CRYPTO-EXEMPT: Zcash's own RedPallas, the Zcash vault's threshold key (bridge endpoint)

pub use crate::frost_sol::{OsEntropy, SLOTS};

/// The FROST identifier of slot `i` (0-based): `i + 1`. `None` past `SLOTS`.
#[must_use]
pub fn slot_id(i: u16) -> Option<frost::Identifier> { // CLASSICAL-CRYPTO-EXEMPT: a Zcash vault slot's identifier (bridge endpoint)
    (i < SLOTS).then(|| frost::Identifier::try_from(i + 1).ok()).flatten()
}

/// The spend's randomizer from its 32-byte `alpha` (a canonical Pallas scalar, as the PCZT carries it). `None` if not canonical.
fn randomizer(alpha: &[u8; 32]) -> Option<frost_rerandomized::Randomizer<frost::PallasBlake2b512>> { // CLASSICAL-CRYPTO-EXEMPT: an Orchard spend's alpha (bridge endpoint)
    frost_rerandomized::Randomizer::deserialize(alpha).ok()
}

/// The vault's spend validating key `ak`: the group key's 32-byte Pallas encoding (ỹ = 0, by the crate's `post_dkg`).
#[must_use]
pub fn ak_bytes(group: &frost::VerifyingKey) -> Option<[u8; 32]> { // CLASSICAL-CRYPTO-EXEMPT: the Zcash vault's ak (bridge endpoint)
    group.serialize().ok()?.try_into().ok()
}

/// The spend's randomized key `rk = ak + [alpha]G`: what Zcash checks the spend-auth signature against.
#[must_use]
pub fn rk_bytes(group: &frost::VerifyingKey, alpha: &[u8; 32]) -> Option<[u8; 32]> { // CLASSICAL-CRYPTO-EXEMPT: an Orchard spend's rk (bridge endpoint)
    let p = frost_rerandomized::RandomizedParams::from_randomizer(group, randomizer(alpha)?);
    p.randomized_verifying_key().serialize().ok()?.try_into().ok()
}

/// Key generation, part 1, for one slot: its secret package (kept) and its round-1 package (broadcast to the vault's slots).
pub fn dkg_part1(slot: u16, max: u16, min: u16) -> Result<(frost::keys::dkg::round1::SecretPackage, frost::keys::dkg::round1::Package), String> { // CLASSICAL-CRYPTO-EXEMPT: Zcash vault key generation (bridge endpoint)
    let id = slot_id(slot).ok_or("a slot past the vault's sixty")?;
    frost::keys::dkg::part1(id, max, min, OsEntropy).map_err(|e| format!("key generation part 1: {e}"))
}

/// Part 2: from the other slots' round-1 packages, this slot's round-2 secret and one round-2 package per other slot (each SECRET
/// to its recipient: the lane seals it to the recipient custodian's ML-KEM key before it rides the mesh).
#[allow(clippy::type_complexity)]
pub fn dkg_part2(
    secret: frost::keys::dkg::round1::SecretPackage,
    round1: &BTreeMap<frost::Identifier, frost::keys::dkg::round1::Package>,
) -> Result<(frost::keys::dkg::round2::SecretPackage, BTreeMap<frost::Identifier, frost::keys::dkg::round2::Package>), String> { // CLASSICAL-CRYPTO-EXEMPT: Zcash vault key generation (bridge endpoint)
    frost::keys::dkg::part2(secret, round1).map_err(|e| format!("key generation part 2: {e}"))
}

/// Part 3: this slot's key package and the vault's public key package (both made even-y by the ciphersuite). A package that does
/// not match its sender's commitments is refused here, so a lying participant ends the generation.
pub fn dkg_part3(
    secret: &frost::keys::dkg::round2::SecretPackage,
    round1: &BTreeMap<frost::Identifier, frost::keys::dkg::round1::Package>,
    round2: &BTreeMap<frost::Identifier, frost::keys::dkg::round2::Package>,
) -> Result<(frost::keys::KeyPackage, frost::keys::PublicKeyPackage), String> { // CLASSICAL-CRYPTO-EXEMPT: Zcash vault key generation (bridge endpoint)
    frost::keys::dkg::part3(secret, round1, round2).map_err(|e| format!("key generation part 3: {e}"))
}

/// Signing, round 1, for one slot: its nonces (kept for this one spend, then dropped) and its commitments (sent).
#[must_use]
pub fn sign_commit(key: &frost::keys::KeyPackage) -> (frost::round1::SigningNonces, frost::round1::SigningCommitments) { // CLASSICAL-CRYPTO-EXEMPT: Zcash vault signing (bridge endpoint)
    frost::round1::commit(key.signing_share(), &mut OsEntropy)
}

/// Signing, round 2, for one slot: its share over `package` (the spend's sighash) for the spend's `rk`, i.e. under `alpha`.
pub fn sign_share(
    package: &frost::SigningPackage,
    nonces: &frost::round1::SigningNonces,
    key: &frost::keys::KeyPackage,
    alpha: &[u8; 32],
) -> Result<frost::round2::SignatureShare, String> { // CLASSICAL-CRYPTO-EXEMPT: Zcash vault signing (bridge endpoint)
    let r = randomizer(alpha).ok_or("the spend's alpha is not a Pallas scalar")?;
    // the crate's own randomized signing with a GIVEN randomizer: Orchard's alpha is fixed by the transaction (the PCZT), so the
    // seed form, whose randomizer depends on the signing commitments, would sign for a key no spend names
    #[allow(deprecated)]
    frost_rerandomized::sign(package, nonces, key, r).map_err(|e| format!("signing: {e}"))
}

/// The spend-auth signature from at least the threshold of shares (each checked against its slot's public share): the 64 bytes
/// Zcash checks under `rk`. Fewer shares, or a bad one, sign nothing.
pub fn aggregate(
    package: &frost::SigningPackage,
    shares: &BTreeMap<frost::Identifier, frost::round2::SignatureShare>,
    public: &frost::keys::PublicKeyPackage,
    alpha: &[u8; 32],
) -> Result<[u8; 64], String> { // CLASSICAL-CRYPTO-EXEMPT: Zcash vault signing (bridge endpoint)
    let r = randomizer(alpha).ok_or("the spend's alpha is not a Pallas scalar")?;
    let params = frost_rerandomized::RandomizedParams::from_randomizer(public.verifying_key(), r);
    let sig = frost_rerandomized::aggregate(package, shares, public, &params).map_err(|e| format!("aggregation: {e}"))?;
    sig.serialize().map_err(|e| format!("aggregation: {e}"))?.try_into().map_err(|_| "aggregation: not 64 bytes".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ B5-ENGINE PIN — A ZCASH VAULT OF SIXTY SLOTS AT THRESHOLD FORTY: dealerless key generation gives one even-y `ak` to every
    /// slot; forty slots sign a sighash under a spend's `alpha`, and RedPallas's own spend-auth verifier (`reddsa::orchard::SpendAuth`,
    /// the check Zcash's consensus makes) accepts it under `rk = ak + [alpha]G` and refuses it under `ak` and under another spend's
    /// `rk`; thirty-nine slots sign nothing; a tampered share is refused at aggregation.
    /// TWO-PARTY-REVIEWED: this pin is the engine's arithmetic with every slot in one process; the cross-node claim (custodians on
    /// different nodes exchange the packages and a zebrad accepts the vault's payout) is the zec-bridge real-node check, row B5-RUN.
    #[test]
    fn b5_sixty_slots_authorize_an_orchard_spend_under_rk_at_two_thirds_and_never_below() {
        let (max, min) = (SLOTS, 40u16);
        let mut first = BTreeMap::new();
        let mut round1 = BTreeMap::new();
        for i in 0..max {
            let (s, p) = dkg_part1(i, max, min).unwrap();
            first.insert(slot_id(i).unwrap(), s);
            round1.insert(slot_id(i).unwrap(), p);
        }
        let mut second = BTreeMap::new();
        let mut inbox: BTreeMap<frost::Identifier, BTreeMap<frost::Identifier, frost::keys::dkg::round2::Package>> = BTreeMap::new();
        for (id, s) in first {
            let others: BTreeMap<_, _> = round1.iter().filter(|(k, _)| **k != id).map(|(k, v)| (*k, v.clone())).collect();
            let (sec, out) = dkg_part2(s, &others).unwrap();
            second.insert(id, sec);
            for (to, pkg) in out {
                inbox.entry(to).or_default().insert(id, pkg);
            }
        }
        let mut keys = BTreeMap::new();
        let mut public = None;
        for (id, sec) in &second {
            let others: BTreeMap<_, _> = round1.iter().filter(|(k, _)| *k != id).map(|(k, v)| (*k, v.clone())).collect();
            let (kp, pp) = dkg_part3(sec, &others, &inbox[id]).unwrap();
            if let Some(p) = &public {
                assert_eq!(p, &pp, "every slot derives the same public key package");
            }
            public = Some(pp);
            keys.insert(*id, kp);
        }
        let public = public.unwrap();
        let ak = ak_bytes(public.verifying_key()).unwrap();
        assert_eq!(ak[31] & 0x80, 0, "⛔ Orchard's ak must have ỹ = 0 (the ciphersuite's post_dkg)");

        // two spends' alphas: canonical Pallas scalars (small values are canonical)
        let mut alpha = [0u8; 32];
        alpha[0] = 0x2a;
        let mut alpha2 = [0u8; 32];
        alpha2[0] = 0x2b;
        let rk = rk_bytes(public.verifying_key(), &alpha).unwrap();
        let rk2 = rk_bytes(public.verifying_key(), &alpha2).unwrap();
        assert_ne!(rk, ak, "a spend's rk is not ak");
        assert_ne!(rk, rk2, "two spends, two rks");

        let zcash_accepts = |key: &[u8; 32], msg: &[u8], sig: &[u8; 64]| -> bool {
            let Ok(vk) = reddsa_frost::VerificationKey::<reddsa_frost::orchard::SpendAuth>::try_from(*key) else { return false }; // CLASSICAL-CRYPTO-EXEMPT: Zcash's own spend-auth verifier (bridge endpoint)
            vk.verify(msg, &reddsa_frost::Signature::<reddsa_frost::orchard::SpendAuth>::from(*sig)).is_ok() // CLASSICAL-CRYPTO-EXEMPT: Zcash's own spend-auth verifier (bridge endpoint)
        };
        let msg = b"an Orchard spend's ZIP 244 sighash".to_vec();
        let signers: Vec<frost::Identifier> = keys.keys().copied().take(usize::from(min)).collect();
        let mut nonces = BTreeMap::new();
        let mut commits = BTreeMap::new();
        for id in &signers {
            let (n, c) = sign_commit(&keys[id]);
            nonces.insert(*id, n);
            commits.insert(*id, c);
        }
        let pkg = frost::SigningPackage::new(commits.clone(), &msg);
        let mut shares = BTreeMap::new();
        for id in &signers {
            shares.insert(*id, sign_share(&pkg, &nonces[id], &keys[id], &alpha).unwrap());
        }
        let sig = aggregate(&pkg, &shares, &public, &alpha).expect("forty slots sign");
        assert!(zcash_accepts(&rk, &msg, &sig), "Zcash's verifier accepts the threshold signature under the spend's rk");
        assert!(!zcash_accepts(&ak, &msg, &sig), "⛔ and refuses it under the unrandomized ak");
        assert!(!zcash_accepts(&rk2, &msg, &sig), "⛔ and under another spend's rk");
        assert!(!zcash_accepts(&rk, b"another sighash", &sig), "⛔ and for another sighash");
        // ⛔ below threshold: a thirty-nine-commitment package is refused
        let few: Vec<frost::Identifier> = signers[..usize::from(min) - 1].to_vec();
        let few_commits: BTreeMap<_, _> = commits.iter().filter(|(k, _)| few.contains(k)).map(|(k, v)| (*k, *v)).collect();
        let few_pkg = frost::SigningPackage::new(few_commits, &msg);
        assert!(sign_share(&few_pkg, &nonces[&few[0]], &keys[&few[0]], &alpha).is_err(), "⛔ a package below threshold is refused");
        // ⛔ a tampered share: one slot's share swapped for another's
        let mut bad = shares.clone();
        let (a, b) = (signers[0], signers[1]);
        let sb = bad[&b];
        bad.insert(a, sb);
        assert!(aggregate(&pkg, &bad, &public, &alpha).is_err(), "⛔ a share that is not its slot's is refused");
        // ⛔ an alpha that is not a canonical scalar signs nothing
        assert!(sign_share(&pkg, &nonces[&signers[0]], &keys[&signers[0]], &[0xff; 32]).is_err(), "⛔ a non-canonical alpha is refused");
        assert_eq!(slot_id(SLOTS), None, "no sixty-first slot");
    }
}
