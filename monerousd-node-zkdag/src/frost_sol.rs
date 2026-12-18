// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ B4 — THE THRESHOLD ENGINE FOR THE SOLANA VAULT (docs/BRIDGE-MORE-COINS-SPEC-20261110.md §3.2 and §3.4; audit row B4).
//!
//! WHAT THIS IS. The vault on Solana is an ORDINARY ACCOUNT whose key is a FROST threshold key (RFC 9591, Ed25519/SHA-512):
//! no program to upgrade, pause or freeze. This module is the engine every custodian runs for it, as arithmetic over the Zcash
//! Foundation's audited crates (`frost-ed25519`, `frost-rerandomized` 3.0.0): dealerless key generation (Pedersen DKG with
//! proofs of knowledge, three parts), two-round signing, aggregation, and the DEPOSIT TWEAK. It reads no chain, holds no key at
//! rest and moves no value; the lane that drives it over the mesh carries its packages.
//!
//! SHARES IN PROPORTION TO BOND, BY CONSTRUCTION. A vault's FROST participants are its SLOTS: the Bitcoin leaf's own slot rule
//! (`btc_tx::custody_slots`: each member's share of sixty slots, threshold two thirds of them) gives every custodian as many FROST
//! identifiers as it holds slots, so the threshold is two thirds of BOND, not of heads, with no second membership rule to drift
//! (the Ethereum vault's `eth_vault::signer_set` reads the same rule). A slot's identifier is its index plus one (`slot_id`).
//!
//! ONE-TIME DEPOSIT ACCOUNTS, BY RE-RANDOMIZATION (BORROWED: `frost-rerandomized`, the construction Zcash's own wallets use). A
//! deposit's account is the group key plus `r·B`, `r` derived from the deposit's tag (`deposit_randomizer`), and the same shares
//! sign for it (`sign_share` / `aggregate` take the randomizer). The crate's note asks for a uniformly random randomizer because
//! Zcash uses it to make two spends unlinkable; here it is the deposit's tweak, derived from the tag a custodian opens from the
//! sealed leg (`eth_vault::deposit_tag`'s twin), so only the depositor and the custodians can link the account to the vault. An
//! Ed25519 challenge hashes the (tweaked) public key, so a signature under one deposit account is never a signature under another.
//!
//! §9.6 / SAFE AT SCALE: one vault's FROST set is at most sixty identifiers (`SLOTS`), whatever the number of nodes that bond;
//! more nodes are more vaults. Key generation is two rounds of at most sixty packages each, signing two rounds of at most sixty
//! commitments and shares: bytes, messages and work are constants of the vault's size, never of the bonded set or height.
//! AI RESISTANT: (c) keys, as a THRESHOLD and never one: a share below threshold signs nothing (`aggregate` refuses), each share
//! verified against its participant's public share, and each custodian signs only a message its own node rebuilt from its chain.
//! A lying participant in key generation is caught by the proofs of knowledge and the commitments (`part2`/`part3` refuse).
//! CLASSICAL-BRIDGE-ENDPOINT: Ed25519 is Solana's own signature, the foreign chain's endpoint; nothing of the MonerousD base layer
//! rests on it. Every line that names the curve is marked so it stays greppable.

use std::collections::BTreeMap;

use frost_ed25519 as frost; // CLASSICAL-CRYPTO-EXEMPT: Solana's own Ed25519, the Solana vault's threshold key (bridge endpoint)
use frost_ed25519::rand_core::{CryptoRng, RngCore}; // CLASSICAL-CRYPTO-EXEMPT: the crate's own RNG traits (bridge endpoint)
/// The engine's types, re-exported so the lanes that carry its packages never name the curve's crate.
pub use frost_ed25519::{keys, round1, round2, Identifier, SigningPackage, VerifyingKey}; // CLASSICAL-CRYPTO-EXEMPT: the Solana vault engine's types (bridge endpoint)

/// The slots a vault's key is cut into: the Bitcoin leaf's (`btc_tx::custody_slots`).
pub const SLOTS: u16 = 60;

/// The operating system's entropy as the crate's RNG (getrandom; a draw that fails panics rather than signs with less).
pub struct OsEntropy;

impl RngCore for OsEntropy {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if getrandom::getrandom(dest).is_err() {
            panic!("the operating system gave no entropy: no key or nonce is made without it");
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), frost_ed25519::rand_core::Error> { // CLASSICAL-CRYPTO-EXEMPT: the crate's RNG error type (bridge endpoint)
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for OsEntropy {}

/// The FROST identifier of slot `i` (0-based): `i + 1`. `None` past `SLOTS`.
#[must_use]
pub fn slot_id(i: u16) -> Option<frost::Identifier> {
    (i < SLOTS).then(|| frost::Identifier::try_from(i + 1).ok()).flatten()
}

/// ⭐ A DEPOSIT'S RANDOMIZER: a scalar from the deposit's tag under this module's domain (64 bytes of blake3's XOF, reduced
/// mod the group order, so it is uniform over the scalars as a function of the tag).
#[must_use]
pub fn deposit_randomizer(tag: &[u8; 32]) -> frost_rerandomized::Randomizer<frost::Ed25519Sha512> { // CLASSICAL-CRYPTO-EXEMPT: the Solana deposit account's tweak (bridge endpoint)
    let mut wide = [0u8; 64];
    blake3::Hasher::new_derive_key("musdm.sol.deposit.randomizer.v1").update(tag).finalize_xof().fill(&mut wide);
    frost_rerandomized::Randomizer::from_scalar(curve25519_dalek::scalar::Scalar::from_bytes_mod_order_wide(&wide)) // CLASSICAL-CRYPTO-EXEMPT: reducing the tweak to a scalar of Solana's curve (bridge endpoint)
}

/// The account (public key, the 32 bytes Solana names an account by) of a vault key `group` for the deposit with `tag`.
#[must_use]
pub fn deposit_account(group: &frost::VerifyingKey, tag: &[u8; 32]) -> Option<[u8; 32]> { // CLASSICAL-CRYPTO-EXEMPT: a Solana account's public key (bridge endpoint)
    let p = frost_rerandomized::RandomizedParams::from_randomizer(group, deposit_randomizer(tag));
    p.randomized_verifying_key().serialize().ok()?.try_into().ok()
}

/// The vault's own account (no tweak): the group key's 32 bytes.
#[must_use]
pub fn vault_account(group: &frost::VerifyingKey) -> Option<[u8; 32]> { // CLASSICAL-CRYPTO-EXEMPT: the Solana vault account's public key (bridge endpoint)
    group.serialize().ok()?.try_into().ok()
}

/// Key generation, part 1, for one slot: its secret package (kept) and its round-1 package (broadcast to the vault's slots).
pub fn dkg_part1(slot: u16, max: u16, min: u16) -> Result<(frost::keys::dkg::round1::SecretPackage, frost::keys::dkg::round1::Package), String> { // CLASSICAL-CRYPTO-EXEMPT: Solana vault key generation (bridge endpoint)
    let id = slot_id(slot).ok_or("a slot past the vault's sixty")?;
    frost::keys::dkg::part1(id, max, min, OsEntropy).map_err(|e| format!("key generation part 1: {e}"))
}

/// Part 2: from the other slots' round-1 packages, this slot's round-2 secret and one round-2 package per other slot (each is
/// SECRET to its recipient: the lane seals it to the recipient custodian's ML-KEM key before it rides the mesh).
#[allow(clippy::type_complexity)]
pub fn dkg_part2(
    secret: frost::keys::dkg::round1::SecretPackage,
    round1: &BTreeMap<frost::Identifier, frost::keys::dkg::round1::Package>,
) -> Result<(frost::keys::dkg::round2::SecretPackage, BTreeMap<frost::Identifier, frost::keys::dkg::round2::Package>), String> { // CLASSICAL-CRYPTO-EXEMPT: Solana vault key generation (bridge endpoint)
    frost::keys::dkg::part2(secret, round1).map_err(|e| format!("key generation part 2: {e}"))
}

/// Part 3: this slot's key package and the vault's public key package. A package that does not match its sender's commitments
/// is refused here, so a lying participant ends the generation instead of producing a key it can steal from.
pub fn dkg_part3(
    secret: &frost::keys::dkg::round2::SecretPackage,
    round1: &BTreeMap<frost::Identifier, frost::keys::dkg::round1::Package>,
    round2: &BTreeMap<frost::Identifier, frost::keys::dkg::round2::Package>,
) -> Result<(frost::keys::KeyPackage, frost::keys::PublicKeyPackage), String> { // CLASSICAL-CRYPTO-EXEMPT: Solana vault key generation (bridge endpoint)
    frost::keys::dkg::part3(secret, round1, round2).map_err(|e| format!("key generation part 3: {e}"))
}

/// Signing, round 1, for one slot: its nonces (kept for this one message, then dropped) and its commitments (sent).
#[must_use]
pub fn sign_commit(key: &frost::keys::KeyPackage) -> (frost::round1::SigningNonces, frost::round1::SigningCommitments) { // CLASSICAL-CRYPTO-EXEMPT: Solana vault signing (bridge endpoint)
    frost::round1::commit(key.signing_share(), &mut OsEntropy)
}

/// Signing, round 2, for one slot: its share over `package`, for the vault account (`tag` `None`) or a deposit account.
pub fn sign_share(
    package: &frost::SigningPackage,
    nonces: &frost::round1::SigningNonces,
    key: &frost::keys::KeyPackage,
    tag: Option<&[u8; 32]>,
) -> Result<frost::round2::SignatureShare, String> { // CLASSICAL-CRYPTO-EXEMPT: Solana vault signing (bridge endpoint)
    match tag {
        None => frost::round2::sign(package, nonces, key).map_err(|e| format!("signing: {e}")),
        // the crate's own randomized signing (`from_randomizer`, then the key package randomized, then `round2::sign`): marked
        // deprecated in favour of a seed form whose randomizer depends on the signing commitments, which would name another account
        // at every signing; a deposit account is a function of its tag, so the randomizer here is the tag's
        #[allow(deprecated)]
        Some(t) => frost_rerandomized::sign(package, nonces, key, deposit_randomizer(t)).map_err(|e| format!("signing: {e}")),
    }
}

/// The signature from at least the threshold of shares (each checked against its slot's public share), for the vault account
/// or a deposit account: the 64 bytes Solana's runtime checks. Fewer shares, or a bad one, sign nothing.
pub fn aggregate(
    package: &frost::SigningPackage,
    shares: &BTreeMap<frost::Identifier, frost::round2::SignatureShare>,
    public: &frost::keys::PublicKeyPackage,
    tag: Option<&[u8; 32]>,
) -> Result<[u8; 64], String> { // CLASSICAL-CRYPTO-EXEMPT: Solana vault signing (bridge endpoint)
    let sig = match tag {
        None => frost::aggregate(package, shares, public),
        Some(t) => {
            let params = frost_rerandomized::RandomizedParams::from_randomizer(public.verifying_key(), deposit_randomizer(t));
            frost_rerandomized::aggregate(package, shares, public, &params)
        }
    }
    .map_err(|e| format!("aggregation: {e}"))?;
    sig.serialize().map_err(|e| format!("aggregation: {e}"))?.try_into().map_err(|_| "aggregation: not 64 bytes".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ B4 PIN — A VAULT OF SIXTY SLOTS AT THRESHOLD FORTY: dealerless key generation over every slot's packages gives one group
    /// key to all; forty slots sign a message for the vault account and for a deposit account, and Solana's own verifier
    /// (`ed25519-dalek`, the check Solana's runtime makes) accepts each under its account's key and refuses it under any other;
    /// thirty-nine slots sign nothing; a tampered share is refused at aggregation.
    /// TWO-PARTY-REVIEWED: this pin is the engine's arithmetic with every slot in one process; the cross-node claim (custodians on
    /// different nodes exchange the packages over the mesh and a Solana validator takes the vault's payout) is the `sol-bridge`
    /// real-node check of row B4.
    #[test]
    fn sixty_slots_sign_for_the_vault_and_its_deposit_accounts_at_two_thirds_and_never_below() {
        let (max, min) = (SLOTS, 40u16);
        let mut s1 = BTreeMap::new();
        let mut r1 = BTreeMap::new();
        for i in 0..max {
            let (s, p) = dkg_part1(i, max, min).unwrap();
            s1.insert(slot_id(i).unwrap(), s);
            r1.insert(slot_id(i).unwrap(), p);
        }
        let mut s2 = BTreeMap::new();
        let mut inbox: BTreeMap<frost::Identifier, BTreeMap<frost::Identifier, frost::keys::dkg::round2::Package>> = BTreeMap::new();
        for (id, s) in s1 {
            let others: BTreeMap<_, _> = r1.iter().filter(|(k, _)| **k != id).map(|(k, v)| (*k, v.clone())).collect();
            let (sec, out) = dkg_part2(s, &others).unwrap();
            s2.insert(id, sec);
            for (to, pkg) in out {
                inbox.entry(to).or_default().insert(id, pkg);
            }
        }
        let mut keys = BTreeMap::new();
        let mut public = None;
        for (id, sec) in &s2 {
            let others: BTreeMap<_, _> = r1.iter().filter(|(k, _)| *k != id).map(|(k, v)| (*k, v.clone())).collect();
            let (kp, pp) = dkg_part3(sec, &others, &inbox[id]).unwrap();
            if let Some(p) = &public {
                assert_eq!(p, &pp, "every slot derives the same public key package");
            }
            public = Some(pp);
            keys.insert(*id, kp);
        }
        let public = public.unwrap();
        let vault = vault_account(public.verifying_key()).unwrap();
        let tag = [7u8; 32];
        let dep = deposit_account(public.verifying_key(), &tag).unwrap();
        assert_ne!(vault, dep, "a deposit account is not the vault's");
        assert_ne!(deposit_account(public.verifying_key(), &[8u8; 32]), Some(dep), "two tags, two accounts");

        let solana_accepts = |acct: &[u8; 32], msg: &[u8], sig: &[u8; 64]| -> bool {
            let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(acct) else { return false }; // CLASSICAL-CRYPTO-EXEMPT: Solana's own verifier (bridge endpoint)
            vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)).is_ok() // CLASSICAL-CRYPTO-EXEMPT: Solana's own verifier (bridge endpoint)
        };
        let msg = b"a Solana transaction message".to_vec();
        let signers: Vec<frost::Identifier> = keys.keys().copied().take(usize::from(min)).collect();
        for (tag_opt, acct, other) in [(None, vault, dep), (Some(tag), dep, vault)] {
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
                shares.insert(*id, sign_share(&pkg, &nonces[id], &keys[id], tag_opt.as_ref()).unwrap());
            }
            let sig = aggregate(&pkg, &shares, &public, tag_opt.as_ref()).expect("forty slots sign");
            assert!(solana_accepts(&acct, &msg, &sig), "Solana's verifier accepts the threshold signature under its account");
            assert!(!solana_accepts(&other, &msg, &sig), "⛔ and refuses it under any other account");
            // ⛔ below threshold: thirty-nine shares of a thirty-nine-commitment package sign nothing
            let few: Vec<frost::Identifier> = signers[..usize::from(min) - 1].to_vec();
            let few_commits: BTreeMap<_, _> = commits.iter().filter(|(k, _)| few.contains(k)).map(|(k, v)| (*k, *v)).collect();
            let few_pkg = frost::SigningPackage::new(few_commits, &msg);
            assert!(sign_share(&few_pkg, &nonces[&few[0]], &keys[&few[0]], tag_opt.as_ref()).is_err(), "⛔ a package below threshold is refused");
            // ⛔ a tampered share: one slot's share swapped for another's
            let mut bad = shares.clone();
            let (a, b) = (signers[0], signers[1]);
            let sb = bad[&b];
            bad.insert(a, sb);
            assert!(aggregate(&pkg, &bad, &public, tag_opt.as_ref()).is_err(), "⛔ a share that is not its slot's is refused");
        }
        assert_eq!(slot_id(SLOTS), None, "no sixty-first slot");
    }
}
