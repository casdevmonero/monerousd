// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ B4-LANE / B5-LANE — THE KEY-GENERATION LANE: the members of a vault's current key row generate the vault's threshold key for
//! a coin whose key cannot be derived from the row (Solana, Zcash), over the mesh, and record it on the chain through the key
//! statement (`vault_key_tx::VaultKeyHeader::CoinKey`). Audits docs/BRIDGE-ETH-WIRING-DEEP-AUDIT-20261128.md B4 and
//! docs/ZCASH-HOLD-AND-BRIDGE-DEEP-AUDIT-20261128.md "B5-LANE, decided".
//!
//! ONE LANE, ANY FROST CIPHERSUITE (B5-LANE). The generation is `frost-core` 3.0.0's own dealerless DKG, generic over the
//! ciphersuite: the Solana vault's (`frost_sol`) and the Zcash vault's RedPallas (`frost_zec`, whose `post_dkg` makes the group
//! key even-y, Orchard's rule for `ak`; `frost_core::keys::dkg::part3` applies it). The coin decides the ciphersuite
//! ([`Curve::of`]); every step below is written once.
//!
//! THE SHAPE (BORROWED: FROST's dealerless key generation, RFC 9591 §C; this chain's key statement). A session is one (vault,
//! row, coin, attempt). Every member runs part 1 for each of ITS slots (the Bitcoin leaf's slot rule over the row's members, in id
//! order: a member holds as many FROST participants as it holds slots), and broadcasts its round-1 packages in ONE message
//! signed with its validator ML-DSA key. When every slot's round-1 package is in, it runs part 2 for its slots and sends, to each
//! other member, ONE message with every round-2 package from its slots to that member's slots, sealed to that member's ML-KEM key
//! (a round-2 package is a secret share: it never rides the mesh in clear). When every round-2 package for its slots is in, part
//! 3 gives it its key packages and the vault's group key; it keeps the packages in the custody keystore and signs the `CoinKey`
//! statement over the group key, which two thirds of the vault's bond must sign alike before the chain records it.
//!
//! THE VAULT'S VIEW SEED (B5-LANE, privacy). A shielded vault (Zcash) needs a viewing key its members share and nobody else holds:
//! derived from the public group key alone, anyone could read every deposit's amount (a cash-layer leak). So every sealed round-2
//! batch also carries its sender's 32 random bytes, and once a member holds every other member's part, the vault's view seed is
//! blake3 over every part in member order ([`view_seed_of`]): each member derives the same seed, an outsider (who sees only
//! ML-KEM ciphertexts) derives nothing. It is kept beside the key packages ([`view_seed`]), for every generated coin alike.
//!
//! ⭐ A-F339 — THE SEED CARRY. A row's seed is born in its own generation, so a member who joined the vault at a LATER row never
//! took part in it, yet an older row stays live (make before break) and pays and hands over under that seed: the payout tag a
//! payment carries (`node_files::payout_tag`) and the notes its view sees. Without the seed that member can never find the payment
//! that settles a leg it books, so the leg stays owed on it forever (its issuance held). So once an attempt, each member of a live
//! row seals that row's seed to every member of the vault's live rows who is not that row's member ([`carry_targets`]; a
//! `GenBody::Carry` message, signed like every other), and the receiver adopts a seed only once members holding at least the row's
//! signing threshold of its slots have sent the SAME value ([`vouch`]): the trust of that row's own signatures, so fewer members
//! can keep a joiner without the seed (it stays held, as before) but can never give it one of theirs. A seed a node already holds
//! is never replaced. The seed reaches nobody outside the vault's live rows: each carry is sealed to its addressee's ML-KEM key.
//!
//! LIVENESS, STATED: the generation needs EVERY slot (part 3 refuses fewer than `max − 1` packages). The attempt number is the
//! chain's own time over `ATTEMPT_MS`, so every member moves to a fresh attempt together when one stalls; a member that never
//! answers leaves the row with no key for that coin, and the previous row's key (alive until retired, make before break) still
//! holds that coin. No other coin, the cash layer or the fold waits on it.
//! §9.6 (a gossip lane, not a chain door): nothing here enters consensus except the key statement, which the chain's own door
//! judges. (2) a round-1 message is its sender's ML-DSA signature over its content, and its slots must be that sender's; a
//! round-2 message the same, and sealed to its recipient. (5) bounded: at most `frost_sol::SLOTS` packages a member a round,
//! one message per member pair, refused past the bounds at decode. (7) SCALE: a vault's members (at most sixteen) and slots
//! (sixty), whatever the bonded set. (8) (c) keys, as a threshold; a lying member's package is refused by part 2 or part 3
//! (its proof of knowledge or its commitment), which ends the attempt, never a key it could steal from.
//! LONG-TERM: one session a row and coin in RAM, dropped once the chain records the key or the row stops being current; the
//! keystore files hold one entry per alive row and coin (key packages; view seed), dropped when the chain retires the row.
//! CLASSICAL-BRIDGE-ENDPOINT: each ciphersuite is its foreign chain's own signature; nothing of the base layer rests on it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use frost_rerandomized::frost_core as fc;
use serde::{Deserialize, Serialize};

use crate::frost_sol::{self, OsEntropy};
use crate::node::Node;
use crate::protocol::WireMsg;

/// The Solana vault's ciphersuite.
type SolSuite = frost_ed25519::Ed25519Sha512; // CLASSICAL-CRYPTO-EXEMPT: Solana's own signature, the Solana vault's key (bridge endpoint)
/// The Zcash vault's ciphersuite (RedPallas, re-randomized FROST, ZIP-312).
type ZecSuite = reddsa_frost::frost::redpallas::PallasBlake2b512; // CLASSICAL-CRYPTO-EXEMPT: Zcash's own RedPallas, the Zcash vault's key (bridge endpoint)

/// A session's attempt lasts this long on the chain's clock before every member starts a fresh one together.
pub const ATTEMPT_MS: u64 = 10 * 60 * 1000;
/// The lane's poll: the payout lanes' cadence.
pub const POLL_MS: u64 = crate::btc_payout::PAYOUT_POLL_MS;
/// The most bytes one message carries (sixty slots' packages; a sealed round-2 batch).
pub const MSG_MAX: usize = 256 * 1024;

/// The ciphersuite a generated coin's key is made in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    Sol,
    Zec,
}

impl Curve {
    /// The ciphersuite of `coin` (a coin ledger whose key the coin table says is generated).
    #[must_use]
    pub fn of(coin: u32) -> Curve {
        if coin == crate::peg::COIN_ZEC_ASSET_ID {
            Curve::Zec
        } else {
            Curve::Sol
        }
    }
}

/// One message of a key generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GenBody {
    /// Every round-1 package of the sender's slots: `(slot, package bytes)`.
    Round1(Vec<(u16, Vec<u8>)>),
    /// Every round-2 package from the sender's slots to the recipient's slots, sealed to the recipient: `(to member, sealed)`.
    Round2([u8; 32], Vec<u8>),
    /// ⭐ A-F339 — a live row's view seed, sealed to a member of the vault's live rows who is not that row's member: `(to member,
    /// sealed 32 bytes)`. The message's `since_tick` names the CARRIED row (any live row, not only the current one), and its sender
    /// must hold slots of that row. Last, so the two variants above keep their encoding (an older build refuses this one unread).
    Carry([u8; 32], Vec<u8>),
}

/// What a sealed round-2 message carries: the packages `(from slot, to slot, bytes)` and the sender's view-seed part.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Batch {
    pkgs: Vec<(u16, u16, Vec<u8>)>,
    seed_part: [u8; 32],
}

/// A key-generation message as it rides the mesh, signed by its sender.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenMsg {
    pub vault: u32,
    pub since_tick: u64,
    pub coin: u32,
    pub attempt: u64,
    pub from: [u8; 32],
    pub body: GenBody,
    pub pubkey: Vec<u8>,
    pub sig: Vec<u8>,
}

impl GenMsg {
    fn statement(&self) -> Vec<u8> {
        let mut m = crate::pqauth::node_statement(b"musdm.frost.keygen.v1");
        m.extend_from_slice(&self.vault.to_le_bytes());
        m.extend_from_slice(&self.since_tick.to_le_bytes());
        m.extend_from_slice(&self.coin.to_le_bytes());
        m.extend_from_slice(&self.attempt.to_le_bytes());
        m.extend_from_slice(&self.from);
        m.extend_from_slice(blake3::hash(&postcard::to_stdvec(&self.body).unwrap_or_default()).as_bytes());
        m
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).unwrap_or_default()
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<GenMsg> {
        if bytes.len() > MSG_MAX {
            return None;
        }
        let m: GenMsg = crate::chain_object::decode_exact(bytes)?;
        let ok = match &m.body {
            GenBody::Round1(p) => !p.is_empty() && p.len() <= usize::from(frost_sol::SLOTS) && p.windows(2).all(|w| w[0].0 < w[1].0),
            GenBody::Round2(_, sealed) | GenBody::Carry(_, sealed) => !sealed.is_empty(),
        };
        (ok && !m.pubkey.is_empty() && !m.sig.is_empty()).then_some(m)
    }
}

/// The slots of each member of a row, in id order: `(member id, first slot, slot count)`. The Bitcoin leaf's own rule
/// (`btc_tx::custody_slots`) over the row's leaf inputs (`row.btc.members`, in the same id order as `row.members`).
#[must_use]
pub fn slots_of(row: &crate::peg::VaultKeyRow) -> Option<(Vec<([u8; 32], u16, u16)>, u16)> {
    if row.members.len() != row.btc.members.len() {
        return None;
    }
    let weights: Vec<u128> = row.btc.members.iter().map(|m| m.1).collect();
    let (slots, k) = crate::btc_tx::custody_slots(&weights)?;
    let mut out = Vec::with_capacity(row.members.len());
    let mut at = 0u16;
    for (id, s) in row.members.iter().zip(slots.iter()) {
        let s = u16::try_from(*s).ok()?;
        out.push((*id, at, s));
        at = at.checked_add(s)?;
    }
    (at == frost_sol::SLOTS).then_some((out, u16::try_from(k).ok()?))
}

/// Seal `plain` to an ML-KEM key: `ct ‖ tag ‖ body`, the body under a blake3 keystream keyed by the shared secret (the custody
/// envelopes' own construction, `peg_attest::seal_delta_to`).
fn seal(ek: &[u8], plain: &[u8]) -> Option<Vec<u8>> {
    let (ss, ct) = crate::pqkem::encapsulate(ek)?;
    let mut body = plain.to_vec();
    let mut ks = vec![0u8; body.len()];
    blake3::Hasher::new_keyed(&blake3::derive_key("MUSD/frost-keygen/stream/v1", &ss)).update(&ct).finalize_xof().fill(&mut ks);
    for (b, k) in body.iter_mut().zip(ks.iter()) {
        *b ^= k;
    }
    let tag = blake3::Hasher::new_derive_key("MUSD/frost-keygen/tag/v1").update(&ss).update(&body).finalize();
    let mut out = ct;
    out.extend_from_slice(&tag.as_bytes()[..16]);
    out.extend_from_slice(&body);
    Some(out)
}

fn open(dk: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    let n = crate::pqkem::ciphertext_len();
    if blob.len() < n + 16 {
        return None;
    }
    let (ct, rest) = blob.split_at(n);
    let (tag, body) = rest.split_at(16);
    let ss = crate::pqkem::decapsulate(ct, dk)?;
    let want = blake3::Hasher::new_derive_key("MUSD/frost-keygen/tag/v1").update(&ss).update(body).finalize();
    if &want.as_bytes()[..16] != tag {
        return None;
    }
    let mut plain = body.to_vec();
    let mut ks = vec![0u8; plain.len()];
    blake3::Hasher::new_keyed(&blake3::derive_key("MUSD/frost-keygen/stream/v1", &ss)).update(ct).finalize_xof().fill(&mut ks);
    for (b, k) in plain.iter_mut().zip(ks.iter()) {
        *b ^= k;
    }
    Some(plain)
}

/// Seal bytes to a vault member's ML-KEM key with the lane's own envelope (the Zcash payout lane seals its PCZT this way).
#[must_use]
pub fn seal_to(ek: &[u8], plain: &[u8]) -> Option<Vec<u8>> {
    seal(ek, plain)
}

/// Open a copy sealed to this member's ML-KEM key; `None` when it is not this member's or was altered.
#[must_use]
pub fn open_sealed(dk: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    open(dk, blob)
}

/// ⭐ THE VAULT'S VIEW SEED from every member's part: blake3 over `(member, part)` in member order. Every member derives the same
/// seed; a set missing a member's part is not the seed (the caller waits for every part).
#[must_use]
pub fn view_seed_of(parts: &BTreeMap<[u8; 32], [u8; 32]>) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("MUSD/vault-view-seed/v1");
    for (member, part) in parts {
        h.update(member);
        h.update(part);
    }
    *h.finalize().as_bytes()
}

/// The FROST identifier of slot `i` (0-based) in ciphersuite `C`: `i + 1`.
fn slot_id<C: fc::Ciphersuite>(i: u16) -> Option<fc::Identifier<C>> {
    (i < frost_sol::SLOTS).then(|| fc::Identifier::<C>::try_from(i + 1).ok()).flatten()
}

type FieldOf<C> = <<C as fc::Ciphersuite>::Group as fc::Group>::Field;

/// ⭐ KEYGEN-ONE-PACKAGE (lane speed5-tests, 2026-12-11) — one own slot's key from DKG round 3 against the vault's ONE public key
/// package `pp` (built once a session from every member's round-1 commitment), or `None` when anything differs from the honest
/// case (the caller then runs frost-core's own `dkg::part3`, which refuses and names the culprit).
///
/// What it checks: the round-2 packages are exactly one from every other slot of the round-1 set; this slot's own round-1
/// commitment is its round-2 secret's; and the summed share `s_i = Σ_ℓ f_ℓ(i)` times the generator is `pp`'s verifying share for
/// `i`. `pp`'s share for `i` is the summed commitment evaluated at `i` (`from_dkg_commitments`), which by linearity is
/// `Σ_ℓ φ_ℓ(i)`: so the check holds exactly when `s_i` lies on the group polynomial, the one thing the key uses (frost-core's
/// per-sender checks are the same equation split by sender, there to NAME a sender; a sender whose share is wrong still fails
/// here unless another sender's error cancels it exactly, and then `s_i` is the honest share). Each sender's proof of knowledge
/// was verified in part 2 (`dkg::part2`). The output is `dkg::part3`'s, byte for byte, held by
/// `tests::keygen_one_package_gives_frost_cores_keys_and_a_bad_share_is_refused`.
///
/// MEASURED why (`sample` of the ecosystem run on 3d4596f20): `dkg::part3` rebuilt the same public key package for each of the
/// 60 slots a member holds and checked 59 shares one by one, `evaluate_vss` ~ 60 × 119 commitment evaluations of the threshold's
/// degree per vault; it was 22-48 % of every wallet UI test that opens a vault. Here: one package (60 evaluations) and one base
/// multiplication a slot. Its cost is the same at every height; it grows with the slots a member holds (≤ 60, `frost_sol::SLOTS`).
fn summed_key<C: fc::Ciphersuite>(
    sec2: &fc::keys::dkg::round2::SecretPackage<C>,
    r2: &BTreeMap<fc::Identifier<C>, fc::keys::dkg::round2::Package<C>>,
    round1: &BTreeMap<fc::Identifier<C>, fc::keys::dkg::round1::Package<C>>,
    pp: &fc::keys::PublicKeyPackage<C>,
) -> Option<(fc::keys::KeyPackage<C>, fc::keys::PublicKeyPackage<C>)> {
    let id = *sec2.identifier();
    let set = r2.len() + 1 == round1.len() && !r2.contains_key(&id) && r2.keys().all(|k| round1.contains_key(k));
    if !set || round1.get(&id).map(|p| p.commitment()) != Some(sec2.commitment()) {
        return None;
    }
    let mut sum = sec2.secret_share();
    for p in r2.values() {
        let ser = <FieldOf<C> as fc::Field>::Serialization::try_from(p.signing_share().serialize().as_slice()).ok()?;
        sum = sum + <FieldOf<C> as fc::Field>::deserialize(&ser).ok()?;
    }
    let share = fc::keys::SigningShare::<C>::deserialize(<FieldOf<C> as fc::Field>::serialize(&sum).as_ref()).ok()?;
    let vs = fc::keys::VerifyingShare::<C>::from(share);
    if pp.verifying_shares().get(&id) != Some(&vs) {
        return None;
    }
    let kp = fc::keys::KeyPackage::new(id, share, vs, *pp.verifying_key(), *sec2.min_signers());
    C::post_dkg(kp, pp.clone()).ok()
}

/// One session's state on this node, in ciphersuite `C`.
struct Session<C: fc::Ciphersuite> {
    attempt: u64,
    mine: Vec<u16>,
    secret1: BTreeMap<u16, fc::keys::dkg::round1::SecretPackage<C>>,
    round1: BTreeMap<fc::Identifier<C>, fc::keys::dkg::round1::Package<C>>,
    secret2: BTreeMap<u16, fc::keys::dkg::round2::SecretPackage<C>>,
    /// per own slot, the round-2 packages addressed to it, by sender
    round2: BTreeMap<u16, BTreeMap<fc::Identifier<C>, fc::keys::dkg::round2::Package<C>>>,
    sent2: bool,
    done: Option<[u8; 32]>,
    /// this member's view-seed part, and every other member's as its sealed batch brought it
    seed_mine: [u8; 32],
    seed_parts: BTreeMap<[u8; 32], [u8; 32]>,
}

impl<C: fc::Ciphersuite> Session<C> {
    /// A fresh attempt: part 1 for every own slot and a fresh view-seed part (the operating system's randomness). `None` when the
    /// operating system gives no entropy: no key generation runs without it, and the node does not stop for it — the caller
    /// skips this coin for this poll and the next poll (`POLL_MS`) asks again, so the wait ends the moment entropy returns.
    fn fresh(attempt: u64, first: u16, count: u16, min: u16) -> Option<Self> {
        let mut seed_mine = [0u8; 32];
        getrandom::getrandom(&mut seed_mine).ok()?;
        let mut s = Session {
            attempt,
            mine: (first..first + count).collect(),
            secret1: BTreeMap::new(),
            round1: BTreeMap::new(),
            secret2: BTreeMap::new(),
            round2: BTreeMap::new(),
            sent2: false,
            done: None,
            seed_mine,
            seed_parts: BTreeMap::new(),
        };
        for slot in first..first + count {
            let Some(id) = slot_id::<C>(slot) else { continue };
            let Ok((sec, pkg)) = fc::keys::dkg::part1(id, frost_sol::SLOTS, min, OsEntropy) else { continue };
            s.round1.insert(id, pkg);
            s.secret1.insert(slot, sec);
        }
        Some(s)
    }

    /// The session `sessions` holds for `key`, made fresh first when there is none, it belongs to another attempt, or it owns no
    /// slot. `None` only when a fresh one was owed and the operating system gave no entropy (`fresh`): the stale one is never used.
    fn current<'a>(
        sessions: &'a mut BTreeMap<(u32, u64, u32), Self>,
        key: (u32, u64, u32),
        attempt: u64,
        first: u16,
        count: u16,
        min: u16,
    ) -> Option<&'a mut Self> {
        let stale = sessions.get(&key).is_none_or(|s| s.attempt != attempt || s.mine.is_empty());
        if stale {
            let s = Self::fresh(attempt, first, count, min)?;
            sessions.insert(key, s);
        }
        sessions.get_mut(&key)
    }

    fn round1_payload(&self) -> Vec<(u16, Vec<u8>)> {
        self.mine.iter().filter_map(|slot| Some((*slot, self.round1.get(&slot_id::<C>(*slot)?)?.serialize().ok()?))).collect()
    }

    fn take_round1(&mut self, pkgs: &[(u16, Vec<u8>)]) {
        for (slot, b) in pkgs {
            // First successfully decoded package per slot in this attempt.
            // A retransmission cannot replace it. A bad first delivery leaves the slot open.
            let Some(id) = slot_id::<C>(*slot) else { continue };
            let std::collections::btree_map::Entry::Vacant(entry) = self.round1.entry(id) else { continue };
            if let Ok(p) = fc::keys::dkg::round1::Package::<C>::deserialize(b) {
                entry.insert(p);
            }
        }
    }

    fn take_batch(&mut self, from: [u8; 32], first: u16, count: u16, batch: Batch) {
        for (from_slot, to_slot, b) in batch.pkgs {
            let from_ok = from_slot >= first && from_slot < first + count;
            if let (true, Some(fid), Ok(p)) = (from_ok, slot_id::<C>(from_slot), fc::keys::dkg::round2::Package::<C>::deserialize(&b)) {
                if self.mine.contains(&to_slot) {
                    self.round2.entry(to_slot).or_default().entry(fid).or_insert(p);
                }
            }
        }
        self.seed_parts.entry(from).or_insert(batch.seed_part);
    }

    /// ⛔⛔ KEYGEN-OFF-LOCK — would part 2 or part 3 do real work now? Exactly their own opening guards (cheap set reads), so a session
    /// goes to a worker only when a part runs, and never while it has nothing to compute.
    fn ready(&self, slots: &[([u8; 32], u16, u16)], me: [u8; 32]) -> bool {
        let part2 = !self.sent2 && self.round1.len() == usize::from(frost_sol::SLOTS);
        let want = usize::from(frost_sol::SLOTS) - 1;
        let part3 = self.done.is_none()
            && self.sent2
            && self.mine.iter().all(|slot| self.round2.get(slot).is_some_and(|m| m.len() == want))
            && slots.iter().filter(|(id, _, c)| *id != me && *c > 0).all(|(id, _, _)| self.seed_parts.contains_key(id));
        part2 || part3
    }

    /// Part 2 once every round-1 package is in: this member's round-2 batches, each with its view-seed part, sealed to each member.
    fn part2(&mut self, slots: &[([u8; 32], u16, u16)], me: [u8; 32], eks: &BTreeMap<[u8; 32], Vec<u8>>) -> Vec<([u8; 32], Vec<u8>)> {
        let mut out = Vec::new();
        if self.sent2 || self.round1.len() != usize::from(frost_sol::SLOTS) {
            return out;
        }
        let mut to_member: BTreeMap<[u8; 32], Vec<(u16, u16, Vec<u8>)>> = BTreeMap::new();
        for slot in self.mine.clone() {
            let Some(sec) = self.secret1.remove(&slot) else { continue };
            let Some(id) = slot_id::<C>(slot) else { continue };
            let others: BTreeMap<_, _> = self.round1.iter().filter(|(k, _)| **k != id).map(|(k, v)| (*k, v.clone())).collect();
            let Ok((sec2, pkgs)) = fc::keys::dkg::part2(sec, &others) else {
                eprintln!("[frost-lane] ⛔ a round-1 package failed part 2 (a member's proof or commitment is not its own): this attempt ends");
                continue;
            };
            self.secret2.insert(slot, sec2);
            for (to, pkg) in pkgs {
                let Some(to_slot) = (0..frost_sol::SLOTS).find(|x| slot_id::<C>(*x) == Some(to)) else { continue };
                let Some(&(owner, _, _)) = slots.iter().find(|(_, f, c)| to_slot >= *f && to_slot < f + c) else { continue };
                if owner == me {
                    self.round2.entry(to_slot).or_default().insert(id, pkg);
                } else if let Ok(b) = pkg.serialize() {
                    to_member.entry(owner).or_default().push((slot, to_slot, b));
                }
            }
        }
        for (owner, pkgs) in to_member {
            let batch = Batch { pkgs, seed_part: self.seed_mine };
            let (Some(ek), Ok(plain)) = (eks.get(&owner), postcard::to_stdvec(&batch)) else { continue };
            if let Some(sealed) = seal(ek, &plain) {
                out.push((owner, sealed));
            }
        }
        self.sent2 = true;
        out
    }

    /// Part 3 once every round-2 package for every own slot is in and every other member's view-seed part: the kept key, its
    /// 32-byte group key and the vault's view seed.
    fn part3(&mut self, slots: &[([u8; 32], u16, u16)], me: [u8; 32]) -> Option<(KeptKey, [u8; 32])> {
        let want = usize::from(frost_sol::SLOTS) - 1;
        if self.done.is_some() || !self.sent2 || !self.mine.iter().all(|slot| self.round2.get(slot).is_some_and(|m| m.len() == want)) {
            return None;
        }
        let others: Vec<[u8; 32]> = slots.iter().filter(|(id, _, c)| *id != me && *c > 0).map(|(id, _, _)| *id).collect();
        if !others.iter().all(|m| self.seed_parts.contains_key(m)) {
            return None;
        }
        let mut kept = KeptKey::default();
        let mut group = None;
        // KEYGEN-ONE-PACKAGE: the vault's public key package, once (`summed_key`); `None` sends every slot to frost-core's part 3
        let commits: BTreeMap<_, _> = self.round1.iter().map(|(k, p)| (*k, p.commitment())).collect();
        let pp_once = fc::keys::PublicKeyPackage::<C>::from_dkg_commitments(&commits).ok();
        for slot in self.mine.clone() {
            let (Some(sec2), Some(r2), Some(id)) = (self.secret2.get(&slot), self.round2.get(&slot), slot_id::<C>(slot)) else { continue };
            let fast = pp_once.as_ref().and_then(|pp| summed_key(sec2, r2, &self.round1, pp));
            let done = fast.map(Ok).unwrap_or_else(|| {
                let others: BTreeMap<_, _> = self.round1.iter().filter(|(k, _)| **k != id).map(|(k, v)| (*k, v.clone())).collect();
                fc::keys::dkg::part3(sec2, &others, r2)
            });
            let Ok((kp, pp)) = done else {
                eprintln!("[frost-lane] ⛔ part 3 refused a round-2 package (not its sender's share): this attempt ends");
                continue;
            };
            let (Ok(kb), Ok(pb)) = (kp.serialize(), pp.serialize()) else { continue };
            kept.slots.push((slot, kb));
            kept.public = pb;
            group = pp.verifying_key().serialize().ok().and_then(|g| <[u8; 32]>::try_from(g.as_slice()).ok());
        }
        let g = group.filter(|_| kept.slots.len() == self.mine.len())?;
        kept.group = g;
        self.done = Some(g);
        let mut parts = self.seed_parts.clone();
        parts.insert(me, self.seed_mine);
        Some((kept, view_seed_of(&parts)))
    }
}

/// What the keystore keeps for a row and coin: this custodian's key packages (by slot) and the vault's public key package.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct KeptKey {
    pub slots: Vec<(u16, Vec<u8>)>,
    pub public: Vec<u8>,
    pub group: [u8; 32],
}

fn keys_path() -> PathBuf {
    crate::persist::state_dir().join(format!("coin-keys-{}.bin", crate::persist::lane_file_tag()))
}

/// The view seeds' own keystore file (beside the key packages; a separate file, so the key file's encoding never changes).
fn seeds_path() -> PathBuf {
    crate::persist::state_dir().join(format!("coin-view-seeds-{}.bin", crate::persist::lane_file_tag()))
}

fn read_seeds() -> BTreeMap<(u32, u64, u32), [u8; 32]> {
    crate::keystore::read_key_file(&seeds_path()).ok().and_then(|b| crate::chain_object::decode_exact(&b)).unwrap_or_default()
}

/// ⭐ A-F344 (Codex's review of 51b29b65d) — the retire marks' own file, a sibling, so neither key file's encoding changes. An
/// unreadable or missing file reads as none, and each wait then starts again from the tip.
fn marks_path() -> PathBuf {
    crate::persist::state_dir().join(format!("coin-key-retire-marks-{}.bin", crate::persist::lane_file_tag()))
}

fn read_marks() -> BTreeMap<(u32, u64, u32), (u64, crate::block::BlockId)> {
    crate::keystore::read_key_file(&marks_path()).ok().and_then(|b| crate::chain_object::decode_exact(&b)).unwrap_or_default()
}

/// ⭐ THE VAULT'S VIEW SEED this custodian holds for a row and coin (its keystore), or `None` when it took no part in the generation
/// and none was carried to it (⭐ A-F339, [`vouch`]).
#[must_use]
pub fn view_seed(vault: u32, since_tick: u64, coin: u32) -> Option<[u8; 32]> {
    read_seeds().get(&(vault, since_tick, coin)).copied()
}

/// ⭐ A-F339 — THE SEED CARRY'S ADDRESSEES: for each live row `(since_tick, its members)` this member belongs to and holds the seed
/// of, every member of any live row of the vault who is not that row's member: `(row, to, seed)`.
/// O1-INFINITY-REVIEWED: the vault's live rows (make before break: a few) times their members (at most sixteen each)
#[must_use]
pub fn carry_targets(rows: &[(u64, Vec<[u8; 32]>)], me: [u8; 32], held: impl Fn(u64) -> Option<[u8; 32]>) -> Vec<(u64, [u8; 32], [u8; 32])> {
    let everyone: std::collections::BTreeSet<[u8; 32]> = rows.iter().flat_map(|(_, m)| m.iter().copied()).collect();
    rows.iter()
        .filter(|(_, members)| members.contains(&me))
        .filter_map(|(since, members)| Some((*since, members, held(*since)?)))
        .flat_map(|(since, members, seed)| everyone.iter().filter(move |m| !members.contains(m)).map(move |to| (since, *to, seed)))
        .collect()
}

/// ⭐ A-F339 — one carried seed, from a member holding `count` of the row's slots (its latest word replaces its earlier one). The
/// seed is adopted once the members vouching for that same value hold at least `min` of the row's slots between them, the
/// threshold the row's own signatures need: fewer can keep the receiver from adopting, never make it adopt a seed of theirs.
/// O1-INFINITY-REVIEWED: one entry per member of the row (at most sixteen)
#[must_use]
pub fn vouch(by: &mut BTreeMap<[u8; 32], ([u8; 32], u16)>, from: [u8; 32], count: u16, seed: [u8; 32], min: u16) -> Option<[u8; 32]> {
    by.insert(from, (seed, count));
    let held: u32 = by.values().filter(|(s, _)| *s == seed).map(|(_, c)| u32::from(*c)).sum();
    (min > 0 && held >= u32::from(min)).then_some(seed)
}

/// The lane.
pub struct FrostLane {
    sol: BTreeMap<(u32, u64, u32), Session<SolSuite>>,
    zec: BTreeMap<(u32, u64, u32), Session<ZecSuite>>,
    kept: BTreeMap<(u32, u64, u32), KeptKey>,
    seeds: BTreeMap<(u32, u64, u32), [u8; 32]>,
    last_poll_ms: u64,
    /// ⛔⛔ KEYGEN-OFF-LOCK (lane o1, 2026-12-02): the sessions whose part 2 or part 3 runs on a worker thread now, the channel their
    /// results come back on, and the messages for those sessions that arrived meanwhile (applied when the session is back).
    /// O1-INFINITY-REVIEWED: at most one entry per live session (two coins a vault), f(fixed constants), never per note or block.
    in_job: std::collections::BTreeSet<(u32, u64, u32)>,
    jobs: (std::sync::mpsc::Sender<Done>, std::sync::mpsc::Receiver<Done>),
    /// O1-INFINITY-REVIEWED: a ring of at most HELD_MSGS_MAX (256) messages, the oldest dropped; never per note or block.
    held_msgs: std::collections::VecDeque<Vec<u8>>,
    /// ⭐ A-F339 — the seeds carried to this node and not yet adopted, by (vault, row, coin), each sender's latest word ([`vouch`]).
    /// O1-FOOTPRINT-REVIEWED: this node's vault's live rows times its generated coins times the row's members (at most sixteen);
    /// a row no longer live is dropped at the next carry
    carried: BTreeMap<(u32, u64, u32), BTreeMap<[u8; 32], ([u8; 32], u16)>>,
    /// ⭐ A-F339 — the attempt this node last carried its seeds in (`None` before its first: the chain's clock starts at 0).
    /// O1-FOOTPRINT-REVIEWED: one number
    last_carry: Option<u64>,
    /// ⭐ A-F344 — the rows held here that [`retired_final`] reads retired, each with the selected tip (its height and block) this
    /// node first read it so at ([`FrostLane::forget_retired`]); kept in their own file (Codex's review of 51b29b65d), so a restart
    /// resumes each wait.
    /// O1-FOOTPRINT-REVIEWED: at most one entry a row held in `kept` or `seeds`, dropped with it
    gone: BTreeMap<(u32, u64, u32), (u64, crate::block::BlockId)>,
    /// ⭐ A-F344 (Codex's review of 1ed530a19) — writes `forget_retired` owes because they failed: (the key files, the mark file).
    /// O1-FOOTPRINT-REVIEWED: two flags
    unsaved: (bool, bool),
}

/// ⭐ A-F344 — CACHE-ONLY: whether a row's key packages and view seed may leave this custodian's files. Its vault's record no longer
/// holds the row, and holds a newer row whose take is final: that row started at or below `final_height` (`Node::payout_final_height`,
/// a blue score; a row's start is the blue score of the block that took it). A row is replaced only by a newer row's take, so once
/// that take is final the row is never current again. The chain retires a replaced row only past its window
/// (`PegLedger::check_vault_key_retire`), on the word of custodians that read its accounts handed over and named, and removes its coin
/// key with it, so no lane may sign for it again. A row missing only because this node's chain is behind or reorganized has no
/// newer row that is final.
#[must_use]
pub fn retired_final(recorded: &[u64], since: u64, final_height: u64) -> bool {
    !recorded.contains(&since) && recorded.iter().any(|s| *s > since && *s <= final_height)
}

/// ⛔⛔ KEYGEN-OFF-LOCK — a session's step that ran on a worker thread, with the session itself, back for the lane to apply.
enum Done {
    Sol((u32, u64, u32), Session<SolSuite>, Step),
    Zec((u32, u64, u32), Session<ZecSuite>, Step),
}

/// The most key-generation messages held for sessions that are out on a worker (the oldest leaves first; a dropped one is re-sent
/// by its member's own poll until the key is recorded).
const HELD_MSGS_MAX: usize = 256;

impl Default for FrostLane {
    fn default() -> Self {
        Self::new()
    }
}

/// What a session step hands back to the lane: messages to sign, and a finished key with its view seed.
type Step = (Vec<GenBody>, Option<(KeptKey, [u8; 32])>);

fn step<C: fc::Ciphersuite>(s: &mut Session<C>, slots: &[([u8; 32], u16, u16)], me: [u8; 32], eks: &BTreeMap<[u8; 32], Vec<u8>>) -> Step {
    let bodies = s.part2(slots, me, eks).into_iter().map(|(owner, sealed)| GenBody::Round2(owner, sealed)).collect();
    (bodies, s.part3(slots, me))
}

impl FrostLane {
    #[must_use]
    pub fn new() -> Self {
        let kept = crate::keystore::read_key_file(&keys_path()).ok().and_then(|b| crate::chain_object::decode_exact(&b)).unwrap_or_default();
        FrostLane {
            sol: BTreeMap::new(),
            zec: BTreeMap::new(),
            kept,
            seeds: read_seeds(),
            last_poll_ms: 0,
            in_job: std::collections::BTreeSet::new(),
            jobs: std::sync::mpsc::channel(),
            held_msgs: std::collections::VecDeque::new(),
            carried: BTreeMap::new(),
            last_carry: None,
            gone: read_marks(),
            unsaved: (false, false),
        }
    }

    /// The key packages this custodian keeps for a row and coin (the signing lane's input).
    #[must_use]
    pub fn kept(&self, vault: u32, since_tick: u64, coin: u32) -> Option<&KeptKey> {
        self.kept.get(&(vault, since_tick, coin))
    }

    /// ⭐ A-F344 (Codex's reviews of 1ed530a19 and 9f103549d) — THE ONE WRITE OF THE KEY FILES: every path that changes `kept` or
    /// `seeds` (a key generated, a seed carried, a retired row let go) writes through here, and a write that failed stays owed
    /// (`unsaved.0`) and is tried again each poll by `forget_retired` until it succeeds, so a key share or seed never lives in memory
    /// alone past a storage fault that clears.
    fn write_keys(&mut self) {
        self.unsaved.0 = !self.save();
    }

    /// Both key files, whole; `true` only when both were written.
    fn save(&self) -> bool {
        let keys = postcard::to_allocvec(&self.kept).ok().is_some_and(|bytes| {
            crate::keystore::write_key_file(&keys_path(), &bytes).map_err(|e| eprintln!("[frost-lane] ⛔ the coin key file was not written: {e}")).is_ok()
        });
        let seeds = postcard::to_allocvec(&self.seeds).ok().is_some_and(|bytes| {
            crate::keystore::write_key_file(&seeds_path(), &bytes).map_err(|e| eprintln!("[frost-lane] ⛔ the view-seed file was not written: {e}")).is_ok()
        });
        keys && seeds
    }

    /// ⭐ A-F344 (Codex's review of 51b29b65d) — the retire marks, in their own file; `true` only when written.
    fn save_marks(&self) -> bool {
        postcard::to_allocvec(&self.gone).ok().is_some_and(|bytes| {
            crate::keystore::write_key_file(&marks_path(), &bytes).map_err(|e| eprintln!("[frost-lane] ⛔ the retire-mark file was not written: {e}")).is_ok()
        })
    }

    fn sign(signer: (&[u8], &[u8]), mut m: GenMsg) -> Option<WireMsg> {
        m.pubkey = signer.0.to_vec();
        m.sig = crate::pqauth::ml_dsa_sign(&m.statement(), signer.1)?;
        Some(WireMsg::CoinKeyGen(m.encode()))
    }

    /// The coins whose vault key a row must generate: every row of the coin table whose key cannot be derived from the row.
    fn coins() -> Vec<u32> {
        crate::bridge_assets::COINS.iter().filter(|c| c.address_kind.key_is_generated()).map(|c| c.coin_ledger).collect()
    }

    /// The poll: for each coin, the current row of this custodian's vault with no key recorded runs its session; re-sends this
    /// node's messages of the attempt until the key is recorded; returns the messages and, once part 3 ran, the key statement
    /// this custodian signed.
    pub fn tick(&mut self, node: &mut Node, signer: Option<(&[u8], &[u8])>, kem: Option<&(Vec<u8>, Vec<u8>)>, now_ms: u64) -> Vec<WireMsg> {
        let mut out = Vec::new();
        if now_ms.saturating_sub(self.last_poll_ms) < POLL_MS {
            return out;
        }
        self.last_poll_ms = now_ms;
        self.forget_retired(node);
        let (Some(signer), Some(_)) = (signer, kem) else { return out };
        let Some(me) = node.custodian_id() else { return out };
        let vault = node.vault_here();
        // CACHE-ONLY: the attempt number is the chain's own clock over ATTEMPT_MS, read to pace this lane's own messages; it moves no state
        let attempt = node.payout_final_time_ms() / ATTEMPT_MS;
        out.extend(self.carry(node, signer, me, vault, attempt));
        let Some(row) = node.peg().vault_key_current(vault).cloned() else { return out };
        // a session whose row is no longer current, or whose key the chain recorded, is over
        let live: Vec<u32> = Self::coins().into_iter().filter(|c| node.peg().vault_coin_key(vault, row.since_tick, *c).is_none()).collect();
        let keep = |(v, t, c): &(u32, u64, u32)| *v == vault && *t == row.since_tick && live.contains(c);
        self.sol.retain(|k, _| keep(k));
        self.zec.retain(|k, _| keep(k));
        let Some((slots, min)) = slots_of(&row) else { return out };
        let Some(&(_, first, count)) = slots.iter().find(|(id, _, _)| *id == me) else { return out };
        for coin in live {
            let key = (vault, row.since_tick, coin);
            if self.in_job.contains(&key) {
                continue; // KEYGEN-OFF-LOCK: its session is on a worker; a fresh one here would be overwritten when it returns
            }
            // no entropy: this coin waits for the next poll, every other coin and the node go on
            let (done, payload) = match Curve::of(coin) {
                Curve::Sol => {
                    let Some(s) = Session::current(&mut self.sol, key, attempt, first, count, min) else { continue };
                    (s.done.is_some(), s.round1_payload())
                }
                Curve::Zec => {
                    let Some(s) = Session::current(&mut self.zec, key, attempt, first, count, min) else { continue };
                    (s.done.is_some(), s.round1_payload())
                }
            };
            if done {
                continue;
            }
            let m = GenMsg { vault, since_tick: row.since_tick, coin, attempt, from: me, body: GenBody::Round1(payload), pubkey: Vec::new(), sig: Vec::new() };
            out.extend(Self::sign(signer, m));
        }
        out.extend(self.advance(node, signer, me, kem));
        out
    }

    /// ⭐ A-F344 — A RETIRED ROW'S KEYS LEAVE THIS NODE. A row's packages and view seed go once [`retired_final`] holds and the
    /// selected tip this node first read it retired at is on the final chain (`gone`): the retire is in that block's past, so it is
    /// final too. A reorganization that replaced that block, even one that carried the retire again, starts the wait again from the
    /// tip. The marks are kept in their own file (Codex's review of 51b29b65d), so a restart resumes each wait however often the node
    /// restarts; only a lost mark file starts the waits again, from the tip. So the key and seed files hold the rows the chain records
    /// and the rows this node read retired at a tip the final height has not yet reached, across restarts, never every row since the
    /// node began. Nothing reads a retired row's keys: every signing and view lane asks only for rows the record holds (the row's coin
    /// key left with it), and a payer trail keeps its own copy of a retired row's key and seed (`node_files::PayerRows`). A coin sent
    /// to a retired row's address after its window is minted by no door, and no lane moves it.
    /// CACHE-ONLY: this custodian's own files.
    fn forget_retired(&mut self, node: &Node) {
        let (Some(at), tip, fin) = (node.selected_tip(), node.tip_height(), node.payout_final_height()) else { return };
        // O1-INFINITY-REVIEWED: the rows this node holds (its vault's recorded rows and those read retired at a tip not yet final)
        // times the vault's recorded rows; one walk down the selected chain from the tip to a mark, once the final height passed it
        let held: std::collections::BTreeSet<(u32, u64, u32)> = self.kept.keys().chain(self.seeds.keys()).copied().collect();
        let marks_before = self.gone.clone();
        self.gone.retain(|k, _| held.contains(k));
        let mut forgotten = Vec::new();
        for key in held {
            let recorded: Vec<u64> = node.peg().vault_keys(key.0).iter().map(|r| r.since_tick).collect();
            if !retired_final(&recorded, key.1, fin) {
                self.gone.remove(&key);
                continue;
            }
            let mark = *self.gone.entry(key).or_insert((tip, at));
            if fin < mark.0 {
                continue;
            }
            if node.selected_chain_block_at(mark.0).is_some_and(|(b, _)| b == mark.1) {
                forgotten.push(key);
            } else {
                self.gone.insert(key, (tip, at));
            }
        }
        for key in &forgotten {
            self.kept.remove(key);
            self.seeds.remove(key);
            self.gone.remove(key);
        }
        if !forgotten.is_empty() {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a count of rows, no vault, row or key
            eprintln!("[frost-lane] the keys and view seeds of {} retired rows let go (their retire final)", forgotten.len());
        }
        // A write that failed stays owed and is tried again each poll until it succeeds (Codex's review of 1ed530a19); state already
        // written is not written again. The key files first: the marks wait for them, so the mark file never drops the mark of a row
        // the key files still hold.
        if !forgotten.is_empty() || self.unsaved.0 {
            self.write_keys();
        }
        self.unsaved.1 |= self.gone != marks_before;
        if self.unsaved.1 && !self.unsaved.0 {
            self.unsaved.1 = !self.save_marks();
        }
    }

    /// Part 2 once every round-1 package is in (and the sealed round-2 batches), part 3 once every round-2 package and every
    /// member's view-seed part is in.
    /// ⛔⛔ KEYGEN-OFF-LOCK (lane o1, 2026-12-02) — PART 2 AND PART 3 RUN ON A WORKER THREAD, NEVER UNDER THE RUNTIME LOCK. MEASURED (run 36,
    /// 3065d675a, a launched rig whose custody vault generates its Solana and Zcash keys at launch): `[msg-slow] ONE CoinKeyGen message held
    /// the rt lock 52454ms` (and 28,787 / 7,739 / 5,358 ms …, 14 such holds on two nodes) — this ran both parts of the 60-slot DKG for every
    /// session on EVERY message, under the lock every RPC and the pump wait on, so the payer's `/submit_pq_tx` timed out and `pay` and
    /// `change` went red ("send refused … timed out reading response"). Now a session READY for a part (`Session::ready`, the parts' own
    /// guards, cheap) leaves its map for a worker thread with clones of what the step reads; its result comes back on `jobs` and is applied
    /// at the lane's next call (`collect_done`, every runtime tick). A message for a session that is out is held (`held_msgs`, bounded) and
    /// applied when it returns. SCALE: one worker a ready session (two coins a vault), each a bounded DKG of `frost_sol::SLOTS` slots.
    /// What stays under the lock: a message's decode and its ML-DSA check, and the result's signing — milliseconds.
    fn advance(&mut self, node: &mut Node, signer: (&[u8], &[u8]), me: [u8; 32], kem: Option<&(Vec<u8>, Vec<u8>)>) -> Vec<WireMsg> {
        let mut out = self.collect_done(node, signer, me, kem);
        let vault = node.vault_here();
        let Some(row) = node.peg().vault_key_current(vault).cloned() else { return out };
        let Some((slots, _)) = slots_of(&row) else { return out };
        let eks: BTreeMap<[u8; 32], Vec<u8>> = node.custodian_eks_of_vault(vault).into_iter().collect();
        let ready_sol: Vec<(u32, u64, u32)> = self.sol.iter().filter(|(_, s)| s.ready(&slots, me)).map(|(k, _)| *k).collect();
        for key in ready_sol {
            let Some(mut s) = self.sol.remove(&key) else { continue };
            let (slots, eks, tx) = (slots.clone(), eks.clone(), self.jobs.0.clone());
            self.in_job.insert(key);
            let _ = std::thread::Builder::new().name("usdmd-keygen".into()).spawn(move || {
                let st = step(&mut s, &slots, me, &eks);
                let _ = tx.send(Done::Sol(key, s, st));
            });
        }
        let ready_zec: Vec<(u32, u64, u32)> = self.zec.iter().filter(|(_, s)| s.ready(&slots, me)).map(|(k, _)| *k).collect();
        for key in ready_zec {
            let Some(mut s) = self.zec.remove(&key) else { continue };
            let (slots, eks, tx) = (slots.clone(), eks.clone(), self.jobs.0.clone());
            self.in_job.insert(key);
            let _ = std::thread::Builder::new().name("usdmd-keygen".into()).spawn(move || {
                let st = step(&mut s, &slots, me, &eks);
                let _ = tx.send(Done::Zec(key, s, st));
            });
        }
        out
    }

    /// ⛔⛔ KEYGEN-OFF-LOCK — the steps the workers finished: each session back in its map, its messages signed, a finished key kept
    /// and its statement signed; then the messages held for it while it was out, applied in arrival order.
    fn collect_done(&mut self, node: &mut Node, signer: (&[u8], &[u8]), me: [u8; 32], kem: Option<&(Vec<u8>, Vec<u8>)>) -> Vec<WireMsg> {
        let mut out = Vec::new();
        let mut finished: Vec<((u32, u64, u32), u64, Step)> = Vec::new();
        while let Ok(d) = self.jobs.1.try_recv() {
            match d {
                Done::Sol(key, s, st) => {
                    finished.push((key, s.attempt, st));
                    self.in_job.remove(&key);
                    self.sol.insert(key, s);
                }
                Done::Zec(key, s, st) => {
                    finished.push((key, s.attempt, st));
                    self.in_job.remove(&key);
                    self.zec.insert(key, s);
                }
            }
        }
        if finished.is_empty() {
            return out;
        }
        for (key, attempt, (bodies, done)) in finished {
            for body in bodies {
                let m = GenMsg { vault: key.0, since_tick: key.1, coin: key.2, attempt, from: me, body, pubkey: Vec::new(), sig: Vec::new() };
                out.extend(Self::sign(signer, m));
            }
            let Some((kept, seed)) = done else { continue };
            let g = kept.group;
            self.kept.insert(key, kept);
            self.seeds.insert(key, seed);
            self.write_keys();
            // DIGITAL-CASH-PRIVACY-REVIEWED: a vault index and a coin kind — public chain structure
            eprintln!("[frost-lane] vault {} generated its key for coin {}: signing the statement", key.0, key.2);
            let header = crate::vault_key_tx::VaultKeyHeader::CoinKey { vault: key.0, since_tick: key.1, coin: key.2, key: g };
            let msg = node.peg().vault_coin_key_msg(key.0, key.1, key.2, &g);
            if let Some(sig) = crate::pqauth::ml_dsa_sign(&msg, signer.1) {
                let ks = crate::vault_key_tx::VaultKeySig { header, pubkey: signer.0.to_vec(), sig };
                let _ = node.vault_key_sig_ingest(&ks, &crate::pqauth::MlDsaVerifier);
                out.push(WireMsg::VaultKeySig(ks.wire()));
            }
        }
        // the messages held while a session was out: applied now that it is back (one still out stays held)
        let held: Vec<Vec<u8>> = self.held_msgs.drain(..).collect();
        for bytes in held {
            let _ = self.apply_msg(&bytes, node, kem);
        }
        out
    }

    /// ⭐ A-F339 — THE SEED CARRY, sent: once an attempt, every live row's seed this member holds, sealed to each member of the vault's
    /// live rows who is not that row's member ([`carry_targets`]), each a signed `GenBody::Carry`. A carry not yet adopted for a row
    /// no longer live is forgotten. The vault's members' ML-KEM keys are the bonded set's (`custodian_eks_of_vault`): a member that
    /// left the vault is carried nothing.
    /// O1-INFINITY-REVIEWED: the vault's live rows times its generated coins times their members, once an attempt
    fn carry(&mut self, node: &Node, signer: (&[u8], &[u8]), me: [u8; 32], vault: u32, attempt: u64) -> Vec<WireMsg> {
        let rows: Vec<(u64, Vec<[u8; 32]>)> =
            node.peg().vault_keys(vault).iter().filter_map(|r| Some((r.since_tick, slots_of(r)?.0.into_iter().map(|(id, _, _)| id).collect()))).collect();
        self.carried.retain(|(v, t, _), _| *v == vault && rows.iter().any(|(s, _)| s == t));
        if self.last_carry == Some(attempt) {
            return Vec::new();
        }
        self.last_carry = Some(attempt);
        let eks: BTreeMap<[u8; 32], Vec<u8>> = node.custodian_eks_of_vault(vault).into_iter().collect();
        let mut out = Vec::new();
        for coin in Self::coins() {
            for (since, to, seed) in carry_targets(&rows, me, |s| self.seeds.get(&(vault, s, coin)).copied()) {
                let Some(sealed) = eks.get(&to).and_then(|ek| seal(ek, &seed)) else { continue };
                let m = GenMsg { vault, since_tick: since, coin, attempt, from: me, body: GenBody::Carry(to, sealed), pubkey: Vec::new(), sig: Vec::new() };
                out.extend(Self::sign(signer, m));
            }
        }
        out
    }

    /// ⭐ A-F339 — THE SEED CARRY, taken: its row live on THIS node's chain and its sender holding slots of that row, under its
    /// signature; relayed unless addressed to this node. Addressed here (its vault this node's, its coin a generated one), it is
    /// opened with this node's ML-KEM key and vouched for ([`vouch`]); a seed this node holds for that row is never replaced.
    fn take_carry(&mut self, m: &GenMsg, to: [u8; 32], sealed: &[u8], node: &Node, kem: Option<&(Vec<u8>, Vec<u8>)>) -> bool {
        let Some(row) = node.peg().vault_keys(m.vault).iter().find(|r| r.since_tick == m.since_tick) else { return false };
        let Some((slots, min)) = slots_of(row) else { return false };
        let Some(&(_, _, count)) = slots.iter().find(|(id, _, _)| *id == m.from) else { return false };
        if crate::pqauth::pubkey_id(&m.pubkey) != m.from || !crate::pqauth::ml_dsa_verify(&m.statement(), &m.pubkey, &m.sig) {
            return false;
        }
        if node.custodian_id() != Some(to) {
            return true;
        }
        let key = (m.vault, m.since_tick, m.coin);
        if m.vault != node.vault_here() || !Self::coins().contains(&m.coin) || self.seeds.contains_key(&key) {
            return false;
        }
        let Some(seed) = kem.and_then(|(_, dk)| open(dk, sealed)).and_then(|p| <[u8; 32]>::try_from(p.as_slice()).ok()) else { return false };
        if let Some(seed) = vouch(self.carried.entry(key).or_default(), m.from, count, seed, min) {
            self.seeds.insert(key, seed);
            self.carried.remove(&key);
            self.write_keys();
            // DIGITAL-CASH-PRIVACY-REVIEWED: a vault index, a row's start tick and a coin kind — public chain structure
            eprintln!("[frost-lane] vault {} row {}: the view seed for coin {} carried to this member, vouched by the row's threshold", key.0, key.1, key.2);
        }
        false
    }

    /// A key-generation message from the mesh: its sender's signature and slots checked against THIS node's chain, its packages
    /// taken into the session; `(relay it, messages to send)`.
    pub fn on_msg(&mut self, bytes: &[u8], node: &mut Node, signer: Option<(&[u8], &[u8])>, kem: Option<&(Vec<u8>, Vec<u8>)>) -> (bool, Vec<WireMsg>) {
        let relay = self.apply_msg(bytes, node, kem);
        let out = match (signer, node.custodian_id()) {
            (Some(sg), Some(me)) => self.advance(node, sg, me, kem),
            _ => Vec::new(),
        };
        (relay, out)
    }

    /// One key-generation message taken into its session (its sender's signature and slots checked); whether to relay it. A message
    /// for a session that is out on a worker (KEYGEN-OFF-LOCK) is HELD and applied when the session is back.
    fn apply_msg(&mut self, bytes: &[u8], node: &mut Node, kem: Option<&(Vec<u8>, Vec<u8>)>) -> bool {
        let Some(m) = GenMsg::decode(bytes) else { return false };
        if let GenBody::Carry(to, sealed) = &m.body {
            return self.take_carry(&m, *to, sealed, node, kem);
        }
        let Some(row) = node.peg().vault_key_current(m.vault).cloned().filter(|r| r.since_tick == m.since_tick) else { return false };
        let Some((slots, _)) = slots_of(&row) else { return false };
        let Some(&(_, first, count)) = slots.iter().find(|(id, _, _)| *id == m.from) else { return false };
        if crate::pqauth::pubkey_id(&m.pubkey) != m.from || !crate::pqauth::ml_dsa_verify(&m.statement(), &m.pubkey, &m.sig) {
            return false;
        }
        let me = node.custodian_id();
        let key = (m.vault, m.since_tick, m.coin);
        let curve = Curve::of(m.coin);
        let out_on_worker = self.in_job.contains(&key);
        if out_on_worker {
            if self.held_msgs.len() >= HELD_MSGS_MAX {
                self.held_msgs.pop_front();
            }
            self.held_msgs.push_back(bytes.to_vec());
            return match &m.body {
                GenBody::Round1(pkgs) => !pkgs.iter().any(|(slot, _)| *slot < first || *slot >= first + count),
                GenBody::Round2(to, _) | GenBody::Carry(to, _) => Some(*to) != me,
            };
        }
        match &m.body {
            GenBody::Round1(pkgs) => {
                // only this sender's own slots
                if pkgs.iter().any(|(slot, _)| *slot < first || *slot >= first + count) {
                    return false;
                }
                match curve {
                    Curve::Sol => {
                        if let Some(s) = self.sol.get_mut(&key).filter(|s| s.attempt == m.attempt) {
                            s.take_round1(pkgs);
                        }
                    }
                    Curve::Zec => {
                        if let Some(s) = self.zec.get_mut(&key).filter(|s| s.attempt == m.attempt) {
                            s.take_round1(pkgs);
                        }
                    }
                }
                true
            }
            GenBody::Round2(to, sealed) => {
                if Some(*to) == me {
                    if let Some(batch) = kem.and_then(|(_, dk)| open(dk, sealed)).and_then(|p| crate::chain_object::decode_exact::<Batch>(&p)) {
                        match curve {
                            Curve::Sol => {
                                if let Some(s) = self.sol.get_mut(&key).filter(|s| s.attempt == m.attempt) {
                                    s.take_batch(m.from, first, count, batch);
                                }
                            }
                            Curve::Zec => {
                                if let Some(s) = self.zec.get_mut(&key).filter(|s| s.attempt == m.attempt) {
                                    s.take_batch(m.from, first, count, batch);
                                }
                            }
                        }
                    }
                    false
                } else {
                    true
                }
            }
            // ⭐ A-F339: a carry is taken before the current row is read (`Self::take_carry`): its row is any live row
            GenBody::Carry(..) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ B4-LANE PIN — THE LANE'S OWN PIECES: a round-2 batch sealed to one member's ML-KEM key opens with that key alone and refuses
    /// a flipped byte; a message's shape is bounded at the decode; a row's slots are the Bitcoin leaf's sixty, in id order.
    /// TWO-PARTY-REVIEWED: these are one side's codecs and rules; the cross-node claim (each member's node exchanges the
    /// packages and every node records one key) is the sol-bridge real-node check of row B4-ROW.
    /// ⭐ B4-LANE DOOR — A KEY-GENERATION MESSAGE IS TAKEN ONLY FOR A ROW THIS NODE'S CHAIN HOLDS: bytes that are no message, and a
    /// well-formed message signed by its sender for a vault row this node's chain does not hold, are each refused and never
    /// relayed; nothing is held for later and no session is touched.
    /// TWO-PARTY-REVIEWED: the sender is a key pair in this test and the chain is a genesis node's (no vault rows); the honest
    /// exchange between members is the B5 pin below and the bridge flows' netsim proofs.
    /// LOCAL-STORAGE-REQUIRED: the lane reads its key file from the node's folder; this test's node folder is a temp folder.
    /// bound: none written (a refused message saves nothing); the temp folder is removed at the end.
    #[test]
    fn a_keygen_message_for_a_row_this_chain_does_not_hold_is_refused_and_never_relayed() {
        let dir = std::env::temp_dir().join(format!("frost-door-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a temp node folder");
        // O1-INFINITY-REVIEWED: a test's own temp datadir for a genesis node; nothing is read back as authority
        crate::persist::with_thread_node_files_for_test(Some((dir.clone(), 47_301)), || {
            let mut node = Node::new(crate::block::genesis_block()).expect("a genesis node");
            let mut lane = FrostLane::new();
            assert!(!lane.apply_msg(b"no message at all", &mut node, None), "⛔ bytes that are no message were taken");
            let (pk, sk) = crate::pqauth::ml_dsa_keypair();
            let m = GenMsg { vault: 0, since_tick: 1, coin: 5, attempt: 0, from: crate::pqauth::pubkey_id(&pk), body: GenBody::Round1(vec![(0, vec![1])]), pubkey: pk.clone(), sig: Vec::new() };
            let Some(WireMsg::CoinKeyGen(bytes)) = FrostLane::sign((&pk, &sk), m) else { panic!("CALIBRATION: the sender signs its message") };
            assert!(GenMsg::decode(&bytes).is_some(), "CALIBRATION: the signed message decodes");
            assert!(!lane.apply_msg(&bytes, &mut node, None), "⛔ a message for a vault row this chain does not hold was taken");
            assert_eq!(lane.on_msg(&bytes, &mut node, None, None), (false, Vec::new()), "⛔ it was relayed, or answered");
            assert!(lane.held_msgs.is_empty() && lane.sol.is_empty() && lane.zec.is_empty(), "⛔ a refused message was held or touched a session");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_keygen_batch_opens_only_for_its_member_and_a_rows_slots_are_the_leafs_sixty() {
        let (ek, dk) = crate::pqkem::keypair();
        let (_, dk2) = crate::pqkem::keypair();
        let sealed = seal(&ek, b"round-2 packages").unwrap();
        assert_eq!(open(&dk, &sealed).as_deref(), Some(&b"round-2 packages"[..]));
        assert_eq!(open(&dk2, &sealed), None, "⛔ another member's key opens nothing");
        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(open(&dk, &bad), None, "⛔ a flipped byte is refused");
        let m = GenMsg { vault: 0, since_tick: 1, coin: 5, attempt: 0, from: [1; 32], body: GenBody::Round1(vec![(0, vec![1]), (1, vec![2])]), pubkey: vec![1], sig: vec![1] };
        assert_eq!(GenMsg::decode(&m.encode()), Some(m.clone()));
        let unsorted = GenMsg { body: GenBody::Round1(vec![(1, vec![2]), (0, vec![1])]), ..m.clone() };
        assert_eq!(GenMsg::decode(&unsorted.encode()), None, "⛔ slots out of order");
        let row = crate::peg::VaultKeyRow {
            members: vec![[1; 32], [2; 32], [3; 32]],
            btc: crate::peg::VaultBtcKey { leaf: [0; 32], members: vec![([1; 32], 500), ([2; 32], 300), ([3; 32], 200)] },
            xmr_address: Vec::new(),
            since_tick: 1,
            replaced_tick: None,
            mixed_tick: 0,
        };
        let (s, k) = slots_of(&row).unwrap();
        assert_eq!(s.iter().map(|x| x.2).sum::<u16>(), frost_sol::SLOTS, "sixty slots in all");
        assert_eq!((s[0].1, s[1].1, s[2].1), (0, s[0].2, s[0].2 + s[1].2), "in id order, one run each");
        assert!(k * 3 >= frost_sol::SLOTS * 2, "the threshold is two thirds of the slots");
    }

    /// S-UNTESTED (lane eco, 2026-12-08): the public seal the Zcash payout lane hands a PCZT through (`zec_payout.rs`): what
    /// `seal_to` seals opens through `open_sealed` with the member's own key alone; another member's key, a flipped byte and a
    /// blob cut short each open nothing.
    /// TWO-PARTY-REVIEWED: one side's envelope; the cross-node hand-off is the zec-bridge real-node check, row B5-RUN.
    #[test]
    fn a_pczt_sealed_to_a_member_opens_for_that_member_alone() {
        let (ek, dk) = crate::pqkem::keypair();
        let (_, dk2) = crate::pqkem::keypair();
        let pczt = b"a partially created zcash transaction".to_vec();
        let sealed = seal_to(&ek, &pczt).expect("a member's key seals");
        assert_ne!(sealed[sealed.len() - pczt.len()..], pczt[..], "⛔ the body travels in the clear");
        assert_eq!(open_sealed(&dk, &sealed), Some(pczt.clone()), "the member opens its copy");
        assert_eq!(open_sealed(&dk2, &sealed), None, "⛔ another member's key opens nothing");
        let mut bent = sealed.clone();
        bent[sealed.len() / 2] ^= 1;
        assert_eq!(open_sealed(&dk, &bent), None, "⛔ a flipped byte is refused");
        assert_eq!(open_sealed(&dk, &sealed[..sealed.len() - 1]), None, "⛔ a blob cut short is refused");
        assert_eq!(seal_to(b"not a key", &pczt), None, "⛔ no envelope to a malformed key");
    }

    /// ⭐ B5-LANE PIN — ONE GENERIC LANE, BOTH CURVES, AND A VIEW SEED NOBODY OUTSIDE HOLDS: three members run the lane's own session
    /// steps (part 1, sealed round-2 batches with their view-seed parts, part 3) for the Zcash ciphersuite; every member ends with
    /// the SAME group key (even-y: Orchard's ak rule) and the SAME view seed; the seed is not a function of the group key (a fresh
    /// generation over the same members gives another seed), and a member missing one part derives no seed.
    /// TWO-PARTY-REVIEWED: the members are sessions in one process; the cross-node claim (each member's node exchanges the batches
    /// over the mesh) is the zec-bridge real-node check, row B5-RUN.
    #[test]
    fn b5_three_members_generate_one_zcash_key_and_one_secret_view_seed() {
        let row = crate::peg::VaultKeyRow {
            members: vec![[1; 32], [2; 32], [3; 32]],
            btc: crate::peg::VaultBtcKey { leaf: [0; 32], members: vec![([1; 32], 500), ([2; 32], 300), ([3; 32], 200)] },
            xmr_address: Vec::new(),
            since_tick: 1,
            replaced_tick: None,
            mixed_tick: 0,
        };
        let (slots, min) = slots_of(&row).unwrap();
        let run = || {
            let kems: BTreeMap<[u8; 32], (Vec<u8>, Vec<u8>)> = slots.iter().map(|(id, _, _)| (*id, crate::pqkem::keypair())).collect();
            let eks: BTreeMap<[u8; 32], Vec<u8>> = kems.iter().map(|(id, (ek, _))| (*id, ek.clone())).collect();
            let mut sessions: BTreeMap<[u8; 32], Session<ZecSuite>> =
                slots.iter().map(|(id, f, c)| (*id, Session::<ZecSuite>::fresh(0, *f, *c, min).expect("the test machine gives entropy"))).collect();
            // round 1: every member's packages to every member
            let r1: Vec<([u8; 32], Vec<(u16, Vec<u8>)>)> = sessions.iter().map(|(id, s)| (*id, s.round1_payload())).collect();
            for s in sessions.values_mut() {
                for (_, p) in &r1 {
                    s.take_round1(p);
                }
            }
            // round 2: each member's sealed batches, opened by their recipient
            let mut mail: Vec<([u8; 32], [u8; 32], Vec<u8>)> = Vec::new();
            for (id, s) in sessions.iter_mut() {
                for (to, sealed) in s.part2(&slots, *id, &eks) {
                    mail.push((*id, to, sealed));
                }
            }
            for (from, to, sealed) in mail {
                let batch: Batch = crate::chain_object::decode_exact(&open(&kems[&to].1, &sealed).unwrap()).unwrap();
                let &(_, f, c) = slots.iter().find(|(id, _, _)| *id == from).unwrap();
                sessions.get_mut(&to).unwrap().take_batch(from, f, c, batch);
            }
            sessions.iter_mut().map(|(id, s)| s.part3(&slots, *id).expect("every member finishes")).collect::<Vec<_>>()
        };
        let a = run();
        assert!(a.windows(2).all(|w| w[0].0.group == w[1].0.group), "every member derives the same group key");
        assert!(a.windows(2).all(|w| w[0].1 == w[1].1), "every member derives the same view seed");
        assert_eq!(a[0].0.group[31] & 0x80, 0, "⛔ the Zcash group key is a valid Orchard ak (even y)");
        let b = run();
        assert_ne!(a[0].1, b[0].1, "⛔ the view seed is the members' secret, not a function of the public structure");
        let mut parts = BTreeMap::new();
        parts.insert([1u8; 32], [9u8; 32]);
        let one = view_seed_of(&parts);
        parts.insert([2u8; 32], [8u8; 32]);
        assert_ne!(one, view_seed_of(&parts), "⛔ a set missing a member's part is not the seed");
    }

    /// ⭐ KEYGEN-ONE-PACKAGE PIN — for 7 members at threshold 5 in both vault suites (Solana's Ed25519, Zcash's RedPallas):
    /// `summed_key` against the one public key package gives every member exactly the key package and public key package
    /// frost-core's `dkg::part3` gives (serialized bytes); a round-2 share altered by one sender makes `summed_key` refuse
    /// (`None`) and frost-core's part 3 refuse naming that sender; a missing sender, an extra package from the member itself and
    /// a member's own commitment swapped each make it refuse. RED before: `summed_key` did not exist (part 3 rebuilt the public
    /// package for every slot).
    /// TWO-PARTY-REVIEWED: seven members' sessions exchange real round-1 and round-2 packages; b5's pin runs the lane's sealed path.
    #[test]
    fn keygen_one_package_gives_frost_cores_keys_and_a_bad_share_is_refused() {
        fn check<C: fc::Ciphersuite>() {
            let (n, t) = (7u16, 5u16);
            let ids: Vec<fc::Identifier<C>> = (1..=n).map(|i| fc::Identifier::<C>::try_from(i).unwrap()).collect();
            let mut s1 = BTreeMap::new();
            let mut r1 = BTreeMap::new();
            for id in &ids {
                let (s, p) = fc::keys::dkg::part1(*id, n, t, OsEntropy).unwrap();
                s1.insert(*id, s);
                r1.insert(*id, p);
            }
            let others_of = |id: &fc::Identifier<C>| r1.iter().filter(|(k, _)| *k != id).map(|(k, v)| (*k, v.clone())).collect::<BTreeMap<_, _>>();
            let mut s2 = BTreeMap::new();
            let mut inbox: BTreeMap<fc::Identifier<C>, BTreeMap<fc::Identifier<C>, fc::keys::dkg::round2::Package<C>>> = BTreeMap::new();
            for id in &ids {
                let (s, out) = fc::keys::dkg::part2(s1[id].clone(), &others_of(id)).unwrap();
                s2.insert(*id, s);
                for (to, p) in out {
                    inbox.entry(to).or_default().insert(*id, p);
                }
            }
            let commits: BTreeMap<_, _> = r1.iter().map(|(k, p)| (*k, p.commitment())).collect();
            let pp = fc::keys::PublicKeyPackage::<C>::from_dkg_commitments(&commits).unwrap();
            for id in &ids {
                let (kp, pk) = summed_key(&s2[id], &inbox[id], &r1, &pp).expect("the honest round finishes on the one package");
                let (kp2, pk2) = fc::keys::dkg::part3(&s2[id], &others_of(id), &inbox[id]).unwrap();
                assert_eq!((kp.serialize().unwrap(), pk.serialize().unwrap()), (kp2.serialize().unwrap(), pk2.serialize().unwrap()), "⛔ the one-package key is not frost-core's");
            }
            let (me, from) = (ids[0], ids[3]);
            let mut bad = inbox[&me].clone();
            let one = <FieldOf<C> as fc::Field>::one();
            let orig = <FieldOf<C> as fc::Field>::deserialize(&<FieldOf<C> as fc::Field>::Serialization::try_from(bad[&from].signing_share().serialize().as_slice()).ok().unwrap()).unwrap();
            let shifted = fc::keys::SigningShare::<C>::deserialize(<FieldOf<C> as fc::Field>::serialize(&(orig + one)).as_ref()).unwrap();
            assert_ne!(&shifted, bad[&from].signing_share(), "PRECONDITION: the altered share differs");
            bad.insert(from, fc::keys::dkg::round2::Package::new(shifted));
            assert!(summed_key(&s2[&me], &bad, &r1, &pp).is_none(), "⛔ an altered share was accepted");
            match fc::keys::dkg::part3(&s2[&me], &others_of(&me), &bad) {
                Err(fc::Error::InvalidSecretShare { culprit, .. }) => assert_eq!(culprit, Some(from), "⛔ frost-core's part 3 names another sender"),
                other => panic!("⛔ frost-core's part 3 did not refuse the altered share: {:?}", other.map(|_| ())),
            }
            let mut missing = inbox[&me].clone();
            missing.remove(&from);
            assert!(summed_key(&s2[&me], &missing, &r1, &pp).is_none(), "⛔ a round with a sender missing finished");
            let mut extra = inbox[&me].clone();
            extra.insert(me, inbox[&ids[1]][&ids[2]].clone());
            assert!(summed_key(&s2[&me], &extra, &r1, &pp).is_none(), "⛔ a package from the member itself was taken");
            let mut swapped = r1.clone();
            swapped.insert(me, r1[&ids[1]].clone());
            assert!(summed_key(&s2[&me], &inbox[&me], &swapped, &pp).is_none(), "⛔ another commitment stood for the member's own");
        }
        check::<SolSuite>();
        check::<ZecSuite>();
    }

    /// ⭐ S-PANIC PIN — THE LANE'S SESSION IS KEPT WHILE ITS ATTEMPT RUNS AND MADE FRESH WHEN IT IS OVER, AND NOTHING CRASHES:
    /// `Session::current` (the one site the lane's `tick` asks) returns the same session (same view-seed part, same round-1
    /// packages) for the same attempt, a fresh one for the next attempt, and a fresh one in place of a session that owns no
    /// slot. The no-entropy branch is `fresh`'s `getrandom(..).ok()?`, which returns `None` instead of the panic it replaced.
    /// TWO-PARTY-REVIEWED: one member's own session store; the exchange between members is b5's pin and the zec-bridge check.
    #[test]
    fn s_panic_a_session_is_kept_for_its_attempt_and_made_fresh_after_it() {
        let mut store: BTreeMap<(u32, u64, u32), Session<ZecSuite>> = BTreeMap::new();
        let key = (0u32, 1u64, 7u32);
        let (first, count, min) = (0u16, 20u16, 40u16);
        let a = Session::current(&mut store, key, 5, first, count, min).map(|s| (s.seed_mine, s.round1_payload()));
        let (seed_a, r1_a) = a.expect("the test machine gives entropy");
        let s = store.get_mut(&key).expect("active test session");
        let id = slot_id::<ZecSuite>(first).expect("first test slot");
        s.round1.remove(&id);
        s.take_round1(&[(first, Vec::new())]);
        assert!(!s.round1.contains_key(&id), "invalid bytes cannot occupy a vacant slot");
        s.take_round1(&r1_a);
        s.take_round1(&[(first, r1_a[1].1.clone())]);
        assert_eq!(s.round1_payload(), r1_a, "a later delivery cannot replace the original");
        assert_eq!(r1_a.len(), usize::from(count), "part 1 for every own slot");
        let again = Session::current(&mut store, key, 5, first, count, min).map(|s| (s.seed_mine, s.round1_payload()));
        assert_eq!(again, Some((seed_a, r1_a.clone())), "the same attempt keeps its session");
        let next = Session::current(&mut store, key, 6, first, count, min).map(|s| (s.attempt, s.seed_mine));
        let (att, seed_b) = next.expect("the test machine gives entropy");
        assert_eq!(att, 6, "the next attempt gets a session of its own");
        assert_ne!(seed_b, seed_a, "⛔ a new attempt never reuses the old view-seed part");
        if let Some(s) = store.get_mut(&key) {
            s.mine.clear();
        }
        let refilled = Session::current(&mut store, key, 6, first, count, min).map(|s| (s.mine.len(), s.seed_mine));
        let (n, seed_c) = refilled.expect("the test machine gives entropy");
        assert_eq!(n, usize::from(count), "a session that owns no slot is made fresh");
        assert_ne!(seed_c, seed_b, "⛔ and with a new view-seed part");
        assert_eq!(store.len(), 1, "one session per (vault, row, coin)");
    }
}
