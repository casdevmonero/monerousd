// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! ⭐ PAYMENT LOCKS (docs/CHAIN-SPEED-ROOT-SPEC-20261110.md §10–§11, stage 1) — a bonded validator signs the PAYMENT.
//!
//! WHY: a payment becomes final today only as part of a block (push → block proof → block relay → settle wait → votes).
//! A payment between two parties needs no place in an order: it needs only that no OTHER spend of the same notes can
//! win. Each bonded validator that holds a pool payment and has passed it through its own pool door signs a LOCK:
//! "these tags are spent by this statement and no other". Locks from two-thirds of stake are a certificate.
//!
//! BORROWED: FastPay (Baudet, Danezis, Sonnino 2020) and Sui's owned-object path — consistent broadcast by the
//! validator set, one signature per object per validator, quorum intersection instead of ordering. The write-ahead
//! record is this tree's own vote guard (`vote_guard`, DB-370): what a key signed reaches the disk before the signature.
//!
//! ⛔ WHAT STAGE 1 IS AND IS NOT. This file makes locks exist, travel and be counted. It changes NO consensus rule: the
//! fold does not read a lock, so a certificate is NOT yet binding against a second spend that a prepared block carries
//! (§11.1). Nothing built on this stage may call a locked payment "final"; it may say how much stake has locked it.
//! Stages 3 and 4 (the fold follows finality; evidence voids the second spend) are what make the word true.
//!
//! THE STATEMENT is what a block publishes for a spend and a validator can recompute from the payment's own bytes: its
//! tags and its two output commitments (`note_transition::SpendTuple`). Two encodings of one spend (the same tags, the
//! same outputs) are one statement, so re-proving a payment is never a conflict.
//!
//! DIGITAL-CASH-PRIVACY-REVIEWED: a lock names a statement digest and a validator. Every node that relays pool
//! payments already holds the payment the digest is taken from; the lock adds "this validator saw it", which the
//! payment's own gossip path already shows to the same nodes. Nothing here is written to a block in the honest case,
//! and no log line in this file prints a tag, a digest, a key or an amount.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Domain of the statement digest.
pub const STATEMENT_DOMAIN: &[u8] = b"musdm.spend.statement.v1";
/// Domain of the signed lock message.
pub const LOCK_DOMAIN: &[u8] = b"musdm.spend.lock.v1";
/// Most tags one statement carries: the constant-width spend's eight (`cover`), never a function of the pool.
pub const MAX_TAGS: usize = 8;
/// Locks one validator signs per tick: a fixed work bound for the tick, never a bound on what it will sign in the end
/// (the next tick takes the next ones).
pub const LOCKS_PER_TICK: usize = 16;
/// The write-ahead table's hard size: a full table signs no further lock until rows lapse (the payment is then simply
/// not locked by this validator and settles through its block as every payment does today — fail closed on the item).
pub const LOCK_TABLE_MAX_ROWS: usize = 65_536;
/// One row of the write-ahead record: `tag ‖ statement ‖ expiry (u64 LE)`.
const ROW_BYTES: usize = 32 + 32 + 8;
const MAGIC: &[u8; 8] = b"MUSDLCK1";

/// The digest of one spend's statement: its tags in the payment's own order, then its two output commitments.
#[must_use]
pub fn statement_of(tags: &[[u8; 32]], out0_cm: &[u8; 32], out1_cm: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(STATEMENT_DOMAIN);
    h.update(&[tags.len().min(usize::from(u8::MAX)) as u8]);
    for t in tags {
        h.update(t);
    }
    h.update(out0_cm);
    h.update(out1_cm);
    *h.finalize().as_bytes()
}

/// The message a lock's signature covers: domain, the network (its genesis commitment, so a lock never replays on
/// another network), the statement, and the fold step at which the payment's anchor leaves the ring.
#[must_use]
pub fn lock_msg(genesis: &[u8], statement: &[u8; 32], expiry: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(LOCK_DOMAIN.len() + 2 + genesis.len() + 32 + 8);
    m.extend_from_slice(LOCK_DOMAIN);
    m.extend_from_slice(&(genesis.len().min(usize::from(u16::MAX)) as u16).to_le_bytes());
    m.extend_from_slice(genesis);
    m.extend_from_slice(statement);
    m.extend_from_slice(&expiry.to_le_bytes());
    m
}

/// ⭐⭐ FIN-CERT-DIRECT D2 (lane speed5-b4, 2026-11-25) — THE LOCK ASK: a payer's node asks each member of its payment's lock committee,
/// aimed at the member's own onion (`mix_request_to`, a kept stream), for the locks it holds on ONE statement: exactly 33 bytes
/// `[BULK_REQ_KIND_LOCK][statement]`. The answer is `LOCK_PAGE_TAG ‖ postcard(Vec<SpendLock>)` (at most `CERT_LOCKS_MAX`), the tag
/// alone when it holds none. No lock is gossiped to every node (D3): a payment's locks cross only its committee's links and the
/// asker's. What protects it (a): every answered lock is verified at the asker's lock door (`Node::ingest_spend_lock`); a member that
/// answers nothing or lies costs the asker one ask. SCALE: one ask a member a payment, on the PAYER's link only.
pub const BULK_REQ_KIND_LOCK: u8 = 40;
/// The answer page's tag.
pub const LOCK_PAGE_TAG: &[u8; 8] = b"LOCKPGE1";

/// ⭐⭐ LF-6 (lane o1, 2026-12-02; docs/LOCK-FINAL-DEEP-AUDIT-20261202.md LF-6) — A LOCK ASK OVER OUR OWN NETWORK: the kind-40 ask's
/// exact bytes under kind 46, answered with the member's OWN lock only (`Node::lock_ask_serve_own`), so the answer fits the one
/// single-use reply block it returns on (`pqmix::runtime::SERVICE_PAGE_MAX`: one ML-DSA-65 lock is ≈ 5.3 KB, two are not). The payer
/// asks every member of the committee, so nothing is lost. AI RESISTANT (a): the lock is verified at the payer's lock door as any.
pub const BULK_REQ_KIND_LOCK_OWN: u8 = 46;

/// The own-lock ask for `a`: [`lock_ask`]'s bytes under [`BULK_REQ_KIND_LOCK_OWN`].
#[must_use]
pub fn lock_ask_own(a: &LockAsk) -> Vec<u8> {
    let mut v = lock_ask(a);
    v[0] = BULK_REQ_KIND_LOCK_OWN;
    v
}

/// The ask an own-lock request states (`None` for any other request or length).
#[must_use]
pub fn parse_lock_ask_own(req: &[u8]) -> Option<LockAsk> {
    if req.len() != LOCK_ASK_BYTES || req[0] != BULK_REQ_KIND_LOCK_OWN {
        return None;
    }
    parse_lock_ask(&lock_ask_from_own(req))
}

/// The kind-40 bytes of an own-lock request (the same ask under the kind every lock door reads).
#[must_use]
pub fn lock_ask_from_own(req: &[u8]) -> Vec<u8> {
    let mut v = req.to_vec();
    if let Some(k) = v.first_mut() {
        *k = BULK_REQ_KIND_LOCK;
    }
    v
}

/// ⭐⭐ FIN-ASK-PREP (lane speed5-b4, 2026-11-25) — THE KEEPALIVE of a PREPARED lock-ask stream: exactly one byte `[41]`, answered with
/// silence (an empty frame) and no other effect, so a stream a payer's node opened BEFORE its tap (`arti_transport` prepared lock
/// streams) stays open under the member's read guard (`BULK_READ_GUARD`, 60 s) until the ONE ask it carries. It states nothing: no
/// statement, no tag, no time a payment is coming. AI RESISTANT (b): it moves nothing and is answered by nothing.
pub const BULK_REQ_KIND_LOCK_KEEP: u8 = 41;

/// ⭐⭐ FIN-ASK-HUB (lane speed5-b4, 2026-11-25; design doc 'FIN-ASK-HUB — DECIDED ON MEASURED LEGS') — A COLLECT at a committee's
/// HUB (its first-drawn member, `Node::lock_hub_of`): the lock ask's own bytes with kind 45 and one stripe byte after them. The hub
/// answers with a STREAM of frames on that stream — each `LOCK_PAGE_TAG ‖ postcard(Vec<SpendLock>)` of the stripe's locks not sent
/// yet (a lock's stripe is its voter id's first byte mod [`HUB_STRIPES`], fixed, so stripes never reshuffle), then
/// [`LOCK_COLLECT_END`] once 2/3 of the committee's weight is held (or its hold runs out). The payer holds one collect on each of
/// its [`HUB_STRIPES`] prepared streams, so a quorum's ≈ 142 KB of signatures crosses as the locks arrive.
/// AI RESISTANT (a): every lock is its member's own signature, checked again at the payer's lock door; a hub can delay (the payer
/// then asks the members directly) but never forge. SCALE: [`HUB_STRIPES`] streams a payment, constant in the committee and the nodes.
pub const BULK_REQ_KIND_LOCK_COLLECT: u8 = 45;
/// The stripes a payer collects a quorum's locks on (MEASURED shape: 4 stripes give P9 p50 1,737 ms on 740 live Tor round trips).
pub const HUB_STRIPES: u8 = 4;
/// What the node's collect serve answers the transport: this tag, `done u8`, then `postcard(Vec<SpendLock>)` of the stripe's held locks.
pub const LOCK_COLLECT_TAG: &[u8; 8] = b"LOCKCOL1";
/// The stream's last frame for one collect.
pub const LOCK_COLLECT_END: &[u8; 8] = b"LOCKEND1";

/// The collect for stripe `stripe` of `a`'s statement.
#[must_use]
pub fn lock_collect(a: &LockAsk, stripe: u8) -> Vec<u8> {
    let mut v = lock_ask(a);
    v[0] = BULK_REQ_KIND_LOCK_COLLECT;
    v.push(stripe);
    v
}

/// The ask and stripe a collect states (`None` for any other request, length or stripe).
#[must_use]
pub fn parse_lock_collect(req: &[u8]) -> Option<(LockAsk, u8)> {
    if req.len() != LOCK_ASK_BYTES + 1 || req[0] != BULK_REQ_KIND_LOCK_COLLECT || req[LOCK_ASK_BYTES] >= HUB_STRIPES {
        return None;
    }
    let mut a = req[..LOCK_ASK_BYTES].to_vec();
    a[0] = BULK_REQ_KIND_LOCK;
    Some((parse_lock_ask(&a)?, req[LOCK_ASK_BYTES]))
}

/// A lock's stripe: its voter id's first byte mod [`HUB_STRIPES`].
#[must_use]
pub fn lock_stripe_of(voter: &[u8; 32]) -> u8 {
    voter[0] % HUB_STRIPES
}

/// Is `req` a prepared stream's keepalive?
#[must_use]
pub fn is_lock_keep(req: &[u8]) -> bool {
    req == [BULK_REQ_KIND_LOCK_KEEP]
}

/// ⭐⭐ FIN-PROMISE P1 (design doc 'DECIDED FIN-PROMISE') — what a lock ask states: the spend's two real tags, its two output
/// commitments and the lock's expiry; the statement is recomputed from them ([`statement_of`]), never taken. No payment bytes: the
/// committee PROMISES ("no other statement for these tags"), the payee verifies validity, and the fold counts a certificate only
/// with its payment carried (FIN-PROMISE-FOLD).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockAsk {
    pub tags: [[u8; 32]; 2],
    pub out0_cm: [u8; 32],
    pub out1_cm: [u8; 32],
    pub expiry: u64,
}

/// The exact length of a lock ask: `[40] ‖ tag0 ‖ tag1 ‖ out0 ‖ out1 ‖ expiry (u64 LE)`.
pub const LOCK_ASK_BYTES: usize = 1 + 4 * 32 + 8;

impl LockAsk {
    #[must_use]
    pub fn statement(&self) -> [u8; 32] {
        statement_of(&self.tags, &self.out0_cm, &self.out1_cm)
    }
}

/// The lock ask's bytes.
#[must_use]
pub fn lock_ask(a: &LockAsk) -> Vec<u8> {
    let mut v = Vec::with_capacity(LOCK_ASK_BYTES);
    v.push(BULK_REQ_KIND_LOCK);
    v.extend_from_slice(&a.tags[0]);
    v.extend_from_slice(&a.tags[1]);
    v.extend_from_slice(&a.out0_cm);
    v.extend_from_slice(&a.out1_cm);
    v.extend_from_slice(&a.expiry.to_le_bytes());
    v
}

/// The ask a request states (`None` for any other request or length).
#[must_use]
pub fn parse_lock_ask(req: &[u8]) -> Option<LockAsk> {
    if req.len() != LOCK_ASK_BYTES || req[0] != BULK_REQ_KIND_LOCK {
        return None;
    }
    let w = |i: usize| -> Option<[u8; 32]> { req[1 + 32 * i..33 + 32 * i].try_into().ok() };
    Some(LockAsk { tags: [w(0)?, w(1)?], out0_cm: w(2)?, out1_cm: w(3)?, expiry: u64::from_le_bytes(req[129..137].try_into().ok()?) })
}

/// One validator's lock on one statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendLock {
    /// The validator's ML-DSA-65 public key (its id is `pqauth::pubkey_id` of this) — or, for a ROUND lock, its 32-byte id itself: the
    /// round vote is verified against the vote key the chain bound to that id (`Class::VoteKey`, RL1), so the lock need not carry the
    /// 1,952-byte identity key.
    pub pubkey: Vec<u8>,
    pub statement: [u8; 32],
    /// The fold step at which the locked payment's anchor leaves the ring: the lock means nothing after it.
    pub expiry: u64,
    /// The ML-DSA-65 signature over `lock_msg` (empty for a round lock).
    pub sig: Vec<u8>,
    /// ⭐ CERT-SETTLE-HASHSIG RL2/RL3 — the ROUND form: the spend's fields and the round lock (`usdm_decider::vote_sig::RoundLock`), or
    /// `None` for an ML-DSA lock. Both forms are valid (a validator signs ML-DSA until its vote key is generated and delegated, RL5).
    pub round: Option<RoundProof>,
}

/// ⭐ RL6 — the most bytes one round lock encodes to: a 32-byte id, the statement and expiry, and the round proof (two tags, two outputs,
/// the vote: 7 + 46·8 + 8·24 field elements, the round path: 8·16, each element at most 5 postcard bytes). A round lock past it is
/// refused at the door before any hashing, so a certificate's work stays `CERT_LOCKS_MAX` verifies of ≈ 172 + 3·24 + 3·16 + 5 permutations.
pub const ROUND_LOCK_WIRE_MAX: usize = 32 + 32 + 10 + 4 * 32 + 5 * (8 + 7 + 46 * 8 + 8 * 24 + 8 * 16) + 64;
// a certificate of `CERT_LOCKS_MAX` round locks fits the class's byte cap
const _: () = assert!(CERT_LOCKS_MAX * ROUND_LOCK_WIRE_MAX + 4_096 <= crate::chain_object::LOCK_CERT_MAX_BYTES);

/// ⭐ RL2 — what a round lock carries besides its vote: the spend's two real tags and two outputs (the round leaf is built from them,
/// `vote_sig::round_leaf`, and they must hash to the lock's statement), and the round lock itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundProof {
    pub tags: [[u8; 32]; 2],
    pub out0_cm: [u8; 32],
    pub out1_cm: [u8; 32],
    pub lock: usdm_decider::vote_sig::RoundLock,
}

/// The network's field tag in a round leaf: the genesis commitment hashed into a 30-bit field element, so a round lock never replays on
/// another network (the role `genesis` plays in `lock_msg`).
#[must_use]
pub fn network_fe(genesis: &[u8]) -> usdm_decider::hiding_decider::Fa4 {
    let mut h = blake3::Hasher::new();
    h.update(b"musdm.lock.round.network.v1");
    h.update(genesis);
    let d = h.finalize();
    let b = d.as_bytes();
    <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::from_u32(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & 0x3fff_ffff)
}

impl SpendLock {
    /// The voter this lock counts for: `H(pubkey)` for an ML-DSA lock, the 32 bytes themselves for a round lock (`None` for a round
    /// lock whose id is not 32 bytes).
    #[must_use]
    pub fn voter(&self) -> Option<[u8; 32]> {
        match self.round {
            None => Some(crate::pqauth::pubkey_id(&self.pubkey)),
            Some(_) => self.pubkey.as_slice().try_into().ok(),
        }
    }

    /// ⭐ RL3 — THE ONE VERIFICATION OF A LOCK, either form, used by the lock door and the certificate's door alike: an ML-DSA lock's
    /// signature over `lock_msg(genesis, statement, expiry)`; a round lock's empty signature, its fields hashing to its statement, and its
    /// round lock verifying (`vote_sig::verify_round_lock`) for the round leaf of those fields under the vote key `vote_key_of(voter)`
    /// (the chain's, RL1). Fail-closed: a round lock for a voter with no registered vote key verifies nothing.
    #[must_use]
    pub fn verifies(
        &self,
        genesis: &[u8],
        verifier: &dyn crate::pqauth::PqVerifier,
        vote_key_of: &dyn Fn(&[u8; 32]) -> Option<usdm_decider::vote_sig::VotePk>,
    ) -> bool {
        match &self.round {
            None => verifier.verify(&self.pubkey, &lock_msg(genesis, &self.statement, self.expiry), &self.sig),
            Some(r) => {
                let Some(voter) = self.voter() else { return false };
                if !self.sig.is_empty() || statement_of(&r.tags, &r.out0_cm, &r.out1_cm) != self.statement {
                    return false;
                }
                let Some(pk) = vote_key_of(&voter) else { return false };
                let leaf = usdm_decider::vote_sig::round_leaf(network_fe(genesis), &r.tags, &r.out0_cm, &r.out1_cm, self.expiry);
                usdm_decider::vote_sig::verify_round_lock(&pk, &leaf, &r.lock)
            }
        }
    }

    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        postcard::to_allocvec(self).unwrap_or_default()
    }

    /// `None` for bytes that are not exactly one lock.
    #[must_use]
    pub fn from_wire(b: &[u8]) -> Option<SpendLock> {
        let (l, rest): (SpendLock, &[u8]) = postcard::take_from_bytes(b).ok()?;
        rest.is_empty().then_some(l)
    }
}

/// Most locks one certificate carries: one per validator, and never more than this many are read. A fixed work bound
/// for the certificate's door; a set larger than this needs lock batches (spec §11.4, "Bytes"), which are not built.
pub const CERT_LOCKS_MAX: usize = 256;

/// ⭐ A CERTIFICATE (spec §11.7): the locks of validators holding at least TWO THIRDS of the finality stake on ONE
/// statement. It is the only thing that voids a second spend, because it is the only set of locks that cannot coexist
/// with a block made final without an honest locker: with `3f+1` validators it has at least `f+1` honest signers, and
/// no `2f+1` validators can finalize a conflicting block without one of them. (Locks from just over one third are NOT
/// enough: §11.7 shows how a dishonest third could then split honest nodes' state.)
/// The certificate states the spend itself (its two real tags and its two outputs), so anyone can recompute the
/// statement the locks sign; nothing in it is new to a reader of the block that later carries the spend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockCertificate {
    /// The certified spend's real tags (its nullifier and its claim tag), in the statement's order.
    /// O1-FOOTPRINT-REVIEWED: at most `MAX_TAGS` entries.
    pub tags: Vec<[u8; 32]>,
    pub out0_cm: [u8; 32],
    pub out1_cm: [u8; 32],
    /// The fold step at which the certified payment's anchor leaves the ring; every lock states the same one.
    pub expiry: u64,
    /// O1-FOOTPRINT-REVIEWED: at most `CERT_LOCKS_MAX` entries, one per validator.
    pub locks: Vec<SpendLock>,
}

/// Why a certificate is refused (said by its door; never a tag, a digest or a key).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertRefusal {
    /// No tags, more tags than a spend has, no locks, or more locks than a certificate carries.
    Shape,
    /// The fold has reached the step at which the certified payment's anchor left the ring.
    Expired,
    /// A lock that names another statement or another expiry than the certificate's.
    ForeignLock,
    /// A lock whose signature does not verify (for this network, this statement, this expiry).
    BadSignature,
    /// One validator signed twice in it.
    DuplicateSigner,
    /// The signers hold less than two thirds of the stake.
    BelowTwoThirds,
}

impl LockCertificate {
    /// The statement the certificate's locks must all sign.
    #[must_use]
    pub fn statement(&self) -> [u8; 32] {
        statement_of(&self.tags, &self.out0_cm, &self.out1_cm)
    }

    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        postcard::to_allocvec(self).unwrap_or_default()
    }

    /// `None` for bytes that are not exactly one certificate.
    #[must_use]
    pub fn from_wire(b: &[u8]) -> Option<LockCertificate> {
        let (c, rest): (LockCertificate, &[u8]) = postcard::take_from_bytes(b).ok()?;
        rest.is_empty().then_some(c)
    }

    /// ⭐ THE ONE VERIFICATION every reader of a certificate runs (the pool door, the voter, the fold): shape; not
    /// expired at `fold_step`; every lock is for THIS statement and THIS expiry; every signature verifies for this
    /// network; no validator counted twice; and the signers' stake (`weight_of`, a signer with none adds nothing) is at
    /// least two thirds of `total`. `Ok(statement)` or the refusal.
    /// §9.6 for the object: (1) PoW — the carrying block's, at its own door. (2) Its own proof — every lock's ML-DSA-65
    /// signature, checked here from the object's bytes. (3) Value — a certificate creates and moves none; at the fold it
    /// can only make a spend of one of its tags with ANOTHER statement lose, the verdict the fold already gives a spend
    /// of a spent tag. (4) Replay — the statement, the network and the expiry are in every signed message; an expired
    /// certificate is refused here. (5) Work — at most `CERT_LOCKS_MAX` signature checks, after the free refusals.
    /// (6) Parity with the lock door (`Node::ingest_spend_lock`): the same message, the same verifier, the same expiry
    /// rule, one signer once; the lock door's "the payment is in my pool" has no counterpart because the certificate
    /// states the spend itself.
    pub fn verify(
        &self,
        genesis: &[u8],
        fold_step: u64,
        verifier: &dyn crate::pqauth::PqVerifier,
        vote_key_of: &dyn Fn(&[u8; 32]) -> Option<usdm_decider::vote_sig::VotePk>,
        weight_of: &dyn Fn(&[u8; 32]) -> u128,
        total: u128,
    ) -> Result<[u8; 32], CertRefusal> {
        if self.tags.is_empty() || self.tags.len() > MAX_TAGS || self.locks.is_empty() || self.locks.len() > CERT_LOCKS_MAX {
            return Err(CertRefusal::Shape);
        }
        if self.expiry <= fold_step {
            return Err(CertRefusal::Expired);
        }
        let statement = self.statement();
        let mut signers: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
        let mut have: u128 = 0;
        for l in &self.locks {
            if l.statement != statement || l.expiry != self.expiry {
                return Err(CertRefusal::ForeignLock);
            }
            let Some(voter) = l.voter() else { return Err(CertRefusal::Shape) };
            if !signers.insert(voter) {
                return Err(CertRefusal::DuplicateSigner);
            }
            if !l.verifies(genesis, verifier, vote_key_of) {
                return Err(CertRefusal::BadSignature);
            }
            have = have.saturating_add(weight_of(&voter));
        }
        if total == 0 || !crate::quorum_math::two_thirds_met(have, total) {
            return Err(CertRefusal::BelowTwoThirds);
        }
        Ok(statement)
    }
}

/// A pool payment this validator may lock now (`Node::lockable_payments`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockCandidate {
    pub statement: [u8; 32],
    /// O1-FOOTPRINT-REVIEWED: at most `MAX_TAGS` entries, a protocol constant.
    pub tags: Vec<[u8; 32]>,
    pub expiry: u64,
    /// ⭐ RL4 — the spend's two output commitments (the round leaf is built from the tags, these and the expiry).
    pub outs: [[u8; 32]; 2],
}

/// ⛔ THE VALIDATOR'S WRITE-AHEAD LOCK TABLE — which statement each tag is locked to, on disk BEFORE a signature for it
/// exists. A validator that signs two statements for one tag hands every node slashing evidence and breaks the one
/// property a certificate rests on, so the table is never held in memory alone ("process-local state is not state"):
/// a restarted validator reads it back and refuses the second statement exactly as it would have before the restart.
///
/// BORROWED: `vote_guard::VoteGuard` (DB-370), itself the slashing-protection record of Ethereum validator clients.
/// A record that exists and cannot be read whole LOCKS the guard: the validator signs no lock rather than guess.
///
/// LOCAL-STORAGE-REQUIRED: this is what THIS key has signed and the chain has not yet seen. No proof, DA record or wire
///   field can hold it: a lock is off-chain by design and only its signer knows it exists, and held in RAM alone a
///   restart would let the key sign a second statement for a locked tag — slashing evidence against an honest
///   operator, and the end of the certificate's guarantee. The same class as the vote guard's record.
/// bound: at most `LOCK_TABLE_MAX_ROWS` live rows of 72 B. Rows are dropped when their lock's anchor leaves the ring,
///   and the record is rewritten whenever dropped rows outnumber live ones, so it never exceeds
///   2 × 65,536 × 72 B + 8 B = 9,437,192 B on disk at ANY height. A full table signs no further lock.
/// O1-FOOTPRINT-REVIEWED: by construction — `reserve` refuses past `max_rows`, a constant; never a term in height.
pub struct LockGuard {
    path: PathBuf,
    /// tag → (statement, expiry).
    by_tag: BTreeMap<[u8; 32], ([u8; 32], u64)>,
    locked: bool,
    /// Rows on disk that `by_tag` no longer holds (expired): the record is rewritten once they outnumber the live rows.
    dead_rows: usize,
    max_rows: usize,
}

impl LockGuard {
    /// The table beside this node's vote key.
    #[must_use]
    pub fn for_node_vote_key() -> LockGuard {
        LockGuard::open(crate::validator::node_vote_key_path().with_extension("lock-guard"))
    }

    /// Open the table at `path`. A missing record is a key that never locked. A record that cannot be read, has a wrong
    /// header, a torn last row, or two statements for one tag locks the guard.
    #[must_use]
    pub fn open(path: PathBuf) -> LockGuard {
        Self::open_with_max(path, LOCK_TABLE_MAX_ROWS)
    }

    fn open_with_max(path: PathBuf, max_rows: usize) -> LockGuard {
        let mut g = LockGuard { path, by_tag: BTreeMap::new(), locked: false, dead_rows: 0, max_rows };
        match std::fs::read(&g.path) {
            Ok(b) => match Self::parse(&b) {
                Some(rows) => g.by_tag = rows,
                None => {
                    eprintln!(
                        "[lock-guard] ⛔ the payment-lock record exists and does not parse — this node SIGNS NO LOCK (a second \
                         lock on one tag would burn its bond). Inspect the record beside the vote key."
                    );
                    g.locked = true;
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!("[lock-guard] ⛔ the payment-lock record cannot be read ({e}) — this node SIGNS NO LOCK.");
                g.locked = true;
            }
        }
        g
    }

    fn parse(b: &[u8]) -> Option<BTreeMap<[u8; 32], ([u8; 32], u64)>> {
        if b.is_empty() {
            return Some(BTreeMap::new());
        }
        let body = b.strip_prefix(MAGIC.as_slice())?;
        if body.len() % ROW_BYTES != 0 {
            return None; // a torn row: what was signed for it is unknown
        }
        let mut rows = BTreeMap::new();
        for r in body.chunks_exact(ROW_BYTES) {
            let tag: [u8; 32] = r[..32].try_into().ok()?;
            let st: [u8; 32] = r[32..64].try_into().ok()?;
            let exp = u64::from_le_bytes(r[64..72].try_into().ok()?);
            match rows.get(&tag) {
                Some((prev, _)) if *prev != st => return None, // two statements for one tag: never written by this code
                _ => {
                    rows.insert(tag, (st, exp));
                }
            }
        }
        Some(rows)
    }

    /// Has the guard refused to work (an unreadable record)?
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// The statement `tag` is locked to, if any.
    #[must_use]
    pub fn statement_for(&self, tag: &[u8; 32]) -> Option<[u8; 32]> {
        self.by_tag.get(tag).map(|(s, _)| *s)
    }

    /// Is every one of `tags` already locked to `statement` (this key signed it before)?
    #[must_use]
    pub fn holds(&self, tags: &[[u8; 32]], statement: &[u8; 32]) -> bool {
        !tags.is_empty() && tags.iter().all(|t| self.by_tag.get(t).is_some_and(|(s, _)| s == statement))
    }

    /// The ONE expiry this key recorded when it locked every one of `tags` to `statement`; `None` when it has not locked
    /// them all to it, or the rows disagree. A lock is signed again (after a restart emptied the node's book) only
    /// under this exact expiry, so one key never states two lifetimes for one statement.
    #[must_use]
    pub fn held_expiry(&self, tags: &[[u8; 32]], statement: &[u8; 32]) -> Option<u64> {
        let (first, rest) = tags.split_first()?;
        let (s, exp) = self.by_tag.get(first)?;
        (s == statement && rest.iter().all(|t| self.by_tag.get(t) == Some(&(*statement, *exp)))).then_some(*exp)
    }

    /// May this key sign a lock for `statement` over `tags`: no tag is locked to a DIFFERENT statement.
    #[must_use]
    pub fn admits(&self, tags: &[[u8; 32]], statement: &[u8; 32]) -> bool {
        !self.locked
            && !tags.is_empty()
            && tags.len() <= MAX_TAGS
            && tags.iter().all(|t| self.by_tag.get(t).is_none_or(|(s, _)| s == statement))
    }

    /// ⛔ WRITE-AHEAD: bind every tag to `statement` on disk BEFORE a signature exists. `true` only when the guard admits
    /// the lock, the table has room, AND the rows reached the disk. On `false` the caller must not sign.
    pub fn reserve(&mut self, tags: &[[u8; 32]], statement: &[u8; 32], expiry: u64) -> bool {
        if !self.admits(tags, statement) {
            return false;
        }
        let mut rows = Vec::with_capacity(tags.len() * ROW_BYTES);
        let mut fresh = 0usize;
        for (i, t) in tags.iter().enumerate() {
            if self.by_tag.contains_key(t) || tags[..i].contains(t) {
                continue; // already bound to this statement (admits checked it is the same one), or named twice
            }
            fresh += 1;
            rows.extend_from_slice(t);
            rows.extend_from_slice(statement);
            rows.extend_from_slice(&expiry.to_le_bytes());
        }
        if self.by_tag.len() + fresh > self.max_rows {
            return false; // the table is full: this payment is not locked by this key (it settles through its block)
        }
        if !rows.is_empty() {
            if let Err(e) = Self::append_durably(&self.path, &rows) {
                eprintln!("[lock-guard] ⛔ the payment-lock record could not be written ({e}) — not signing.");
                return false;
            }
        }
        for t in tags {
            self.by_tag.entry(*t).or_insert((*statement, expiry));
        }
        true
    }

    /// Append `rows` (whole rows only) and sync them; a new record starts with the header.
    /// LOCAL-STORAGE-REQUIRED: the write-ahead rows of [`LockGuard`] — see its declaration for why nothing else can hold them.
    /// bound: the record never exceeds 2 × `LOCK_TABLE_MAX_ROWS` × 72 B + 8 B (`reserve` refuses past the row limit).
    fn append_durably(path: &Path, rows: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        let fresh = std::fs::metadata(path).map(|m| m.len() == 0).unwrap_or(true);
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        let mut buf = Vec::with_capacity(MAGIC.len() + rows.len());
        if fresh {
            buf.extend_from_slice(MAGIC);
        }
        buf.extend_from_slice(rows);
        f.write_all(&buf)?; // one write: a crash leaves the record without these rows or, at worst, torn — and a torn record locks
        // SIM-FLUSH: `sync_all` in a node binary, exactly as before; the write itself is unchanged.
        // LOCAL-STORAGE-REQUIRED: the same write-ahead record as before (the declaration above); only how its flush is called moves.
        // bound: unchanged, 2 × `LOCK_TABLE_MAX_ROWS` × 72 B + 8 B.
        crate::node_files::sync_durably(&f)?;
        if fresh {
            if let Some(dir) = path.parent() {
                crate::node_files::sync_durably(&std::fs::File::open(dir)?)?;
            }
        }
        Ok(())
    }

    /// Drop every lock whose payment can no longer settle: its anchor left the ring at fold step `expiry`, and this node's
    /// fold has reached `fold_step`. The record is rewritten (to a sibling, synced, renamed) once the dropped rows
    /// outnumber the live ones, so it never grows with height.
    pub fn expire(&mut self, fold_step: u64) {
        self.expire_beyond(fold_step, u64::MAX);
    }

    /// ⛔⛔ CANON-LOCK-CLOCK-HANDOFF (A-F179, lane o1, 2026-12-01) — [`Self::expire`], and also drop every lock whose expiry lies past
    /// `latest`, the furthest expiry the lock clock can state now. Under the constant chain a lock's expiry is its payment's stated
    /// epoch + 1 (`Node::lock_expiry_of`), so no live lock lies past the open epoch + 1; a row past it was written in the RETIRED clock's
    /// coordinates (fold steps, tens of thousands on the live chain) by the binary before the upgrade, and its payment's spend form is
    /// refused under the switch. Kept, such rows never expire under the epoch clock and fill the table (`LOCK_TABLE_MAX_ROWS`), and a
    /// full table reserves nothing (`reserve` → false): no lock is ever signed again, a finality halt. TWO COORDINATE SPACES SHARING
    /// ONE NAME (AGENTS.md §6). SOUND: a dropped row only frees a tag of a spend no door admits any more; a live canon lock is never
    /// past `latest`. cons: none — the record is compacted by the same rule as an expiry.
    pub fn expire_beyond(&mut self, fold_step: u64, latest: u64) {
        if self.locked {
            return;
        }
        let before = self.by_tag.len();
        self.by_tag.retain(|_, (_, exp)| *exp > fold_step && *exp <= latest);
        self.dead_rows += before - self.by_tag.len();
        if self.dead_rows > self.by_tag.len() && self.dead_rows > 0 {
            match self.rewrite_durably() {
                Ok(()) => self.dead_rows = 0,
                Err(e) => eprintln!("[lock-guard] the payment-lock record could not be compacted ({e}); it stays as it is."),
            }
        }
    }

    /// LOCAL-STORAGE-REQUIRED: the compaction of [`LockGuard`]'s own record — the same bytes, without the lapsed rows.
    /// bound: `LOCK_TABLE_MAX_ROWS` × 72 B + 8 B for the rewritten record; the sibling is renamed over the old one.
    fn rewrite_durably(&self) -> std::io::Result<()> {
        use std::io::Write;
        let tmp = self.path.with_extension("lock-guard.tmp");
        let mut buf = Vec::with_capacity(MAGIC.len() + self.by_tag.len() * ROW_BYTES);
        buf.extend_from_slice(MAGIC);
        for (tag, (st, exp)) in &self.by_tag {
            buf.extend_from_slice(tag);
            buf.extend_from_slice(st);
            buf.extend_from_slice(&exp.to_le_bytes());
        }
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&buf)?;
            // SIM-FLUSH: `sync_all` in a node binary, exactly as before; the write itself is unchanged.
            // LOCAL-STORAGE-REQUIRED: the same compaction of the write-ahead record as before; only how its flush is called moves.
            // bound: unchanged, `LOCK_TABLE_MAX_ROWS` × 72 B + 8 B.
            crate::node_files::sync_durably(&f)?;
        }
        std::fs::rename(&tmp, &self.path)?;
        if let Some(dir) = self.path.parent() {
            crate::node_files::sync_durably(&std::fs::File::open(dir)?)?;
        }
        Ok(())
    }

    /// Tags this key holds locked (for a readout and the pins).
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_tag.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_tag.is_empty()
    }
}

/// ⭐⭐ FIN-STAGE S3 (lane speed5-b4, 2026-11-25) — THE ONE LOCK SIGNER: this node's write-ahead lock table and its vote key, owned by the
/// runtime (`NodeRuntime::lock_signer`) so the 200 ms lock tick AND a payer's lock ask sign through the same table — one owner of
/// the write-ahead record, never two (a second holder could promise one tag to two statements). Signing on the ask takes the tick
/// and the payer's poll off the path to finality (design doc 'FIN-STAGE').
pub struct LockSigner {
    pub guard: LockGuard,
    pub pk: Vec<u8>,
    pub sk: Vec<u8>,
    /// ⭐ RL4 — this validator's round signer (its own vote key), once generated (RL5); locks are signed as round votes while the chain
    /// holds its public key as this validator's vote key, as ML-DSA locks otherwise.
    pub round: Option<usdm_decider::vote_sig::RoundSigner>,
    /// The serial of the key `round` signs with (its epoch write-ahead record is that serial's, `lock_vote::write_next_epoch`).
    pub round_serial: u64,
}

/// Locks signed a tick at most (the tick's work bound).
pub const LOCKS_A_TICK: usize = LOCKS_PER_TICK;

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("musd-lock-guard-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&d);
        d
    }

    fn t(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn one_spend_has_one_statement_and_any_changed_part_is_another() {
        let s = statement_of(&[t(1), t(2)], &t(3), &t(4));
        assert_eq!(s, statement_of(&[t(1), t(2)], &t(3), &t(4)), "the same spend states the same thing");
        assert_ne!(s, statement_of(&[t(1), t(9)], &t(3), &t(4)), "another tag is another statement");
        assert_ne!(s, statement_of(&[t(2), t(1)], &t(3), &t(4)), "the tags' order is part of the statement");
        assert_ne!(s, statement_of(&[t(1), t(2)], &t(9), &t(4)), "another first output is another statement");
        assert_ne!(s, statement_of(&[t(1), t(2)], &t(3), &t(9)), "another second output is another statement");
        assert_ne!(s, statement_of(&[t(1)], &t(2), &t(3)), "a tag is never read as an output: the count is hashed");
    }

    #[test]
    fn the_lock_message_binds_the_network_the_statement_and_the_expiry() {
        let m = lock_msg(b"net-a", &t(7), 100);
        assert_ne!(m, lock_msg(b"net-b", &t(7), 100), "a lock for one network is not a lock for another");
        assert_ne!(m, lock_msg(b"net-a", &t(8), 100));
        assert_ne!(m, lock_msg(b"net-a", &t(7), 101));
        assert_ne!(lock_msg(b"ab", &t(7), 1), lock_msg(b"a", &t(7), 1), "the network's length is part of the message");
    }

    #[test]
    fn a_lock_survives_the_wire_and_trailing_bytes_are_refused() {
        let l = SpendLock { pubkey: vec![1, 2, 3], statement: t(5), expiry: 42, sig: vec![9; 40], round: None };
        let w = l.to_wire();
        assert_eq!(SpendLock::from_wire(&w), Some(l));
        let mut longer = w.clone();
        longer.push(0);
        assert_eq!(SpendLock::from_wire(&longer), None, "one lock, nothing after it");
        assert_eq!(SpendLock::from_wire(&w[..w.len() - 1]), None);
    }

    /// ⛔ THE PROPERTY A CERTIFICATE RESTS ON: one validator, one statement per tag — refused by the table, before any
    /// signature, and still refused after a restart.
    #[test]
    fn a_tag_locked_to_one_statement_is_refused_to_every_other_and_a_restart_changes_nothing() {
        let p = tmp("second");
        let mut g = LockGuard::open(p.clone());
        assert!(g.reserve(&[t(1), t(2)], &t(0xA), 500), "the first lock on fresh tags is written");
        assert!(g.holds(&[t(1), t(2)], &t(0xA)));
        assert!(!g.admits(&[t(1)], &t(0xB)), "a second statement for a locked tag is not admitted");
        assert!(!g.reserve(&[t(1)], &t(0xB), 500), "and never reaches the disk");
        assert!(!g.reserve(&[t(3), t(2)], &t(0xB), 500), "one locked tag among fresh ones refuses the whole lock");
        assert_eq!(g.statement_for(&t(3)), None, "a refused lock binds none of its tags");
        assert!(g.reserve(&[t(1), t(2)], &t(0xA), 500), "the same statement again is the same lock");
        drop(g);
        let mut again = LockGuard::open(p.clone());
        assert!(!again.is_locked());
        assert_eq!(again.statement_for(&t(1)), Some(t(0xA)), "the restarted validator still holds its lock");
        assert!(!again.reserve(&[t(2)], &t(0xC), 900), "and refuses the second statement exactly as before");
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn a_record_that_cannot_be_read_whole_signs_nothing() {
        let p = tmp("torn");
        let mut g = LockGuard::open(p.clone());
        assert!(g.reserve(&[t(1)], &t(0xA), 500));
        drop(g);
        // a torn last row
        let mut b = std::fs::read(&p).unwrap();
        b.extend_from_slice(&[7u8; 10]);
        std::fs::write(&p, &b).unwrap();
        let mut torn = LockGuard::open(p.clone());
        assert!(torn.is_locked(), "a torn record locks the guard");
        assert!(!torn.reserve(&[t(9)], &t(0xB), 500), "a locked guard signs nothing, not even on fresh tags");
        // a wrong header
        std::fs::write(&p, b"NOTALOCK").unwrap();
        assert!(LockGuard::open(p.clone()).is_locked());
        // two statements for one tag (never written by this code: a tampered record)
        let mut bad = MAGIC.to_vec();
        for st in [0xAu8, 0xB] {
            bad.extend_from_slice(&t(1));
            bad.extend_from_slice(&t(st));
            bad.extend_from_slice(&500u64.to_le_bytes());
        }
        std::fs::write(&p, &bad).unwrap();
        assert!(LockGuard::open(p.clone()).is_locked(), "a record holding two statements for one tag is refused whole");
        let _ = std::fs::remove_file(p);
    }

    /// ⛔ CANON-LOCK-CLOCK-HANDOFF — a record written in the retired clock's coordinates (fold-step expiries) is dropped by the epoch
    /// clock's expiry, so a full table of such rows cannot stop every later lock; a live canon lock (expiry = open epoch + 1) stays.
    /// RED on `expire` alone: the fold-step rows outlive every epoch and the table stays full.
    #[test]
    fn canon_lock_clock_handoff_rows_of_the_retired_clock_leave_and_free_the_table() {
        let p = tmp("handoff");
        let mut g = LockGuard::open(p.clone());
        for i in 0..8u8 {
            assert!(g.reserve(&[t(i)], &t(0xA0 + i), 80_000 + u64::from(i)), "CALIBRATION: rows of the fold-step clock");
        }
        assert!(g.reserve(&[t(0x40)], &t(0xC0), 4), "a live canon lock: the open epoch 3's payment");
        g.expire(3);
        assert_eq!(g.len(), 9, "CALIBRATION: by the plain expiry every fold-step row outlives epoch 3");
        g.expire_beyond(3, 4);
        assert_eq!(g.len(), 1, "⛔ a row of the retired clock outlived the switch");
        assert_eq!(g.statement_for(&t(0x40)), Some(t(0xC0)), "⛔ the live canon lock was dropped");
        assert!(g.reserve(&[t(0)], &t(0xEE), 4), "the freed tag may be locked to a payment of the open epoch");
        drop(g);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn an_expired_lock_frees_its_tag_and_the_record_does_not_grow() {
        let p = tmp("expire");
        let mut g = LockGuard::open(p.clone());
        for i in 0..8u8 {
            assert!(g.reserve(&[t(i)], &t(0xA0 + i), 100 + u64::from(i)));
        }
        let full = std::fs::metadata(&p).unwrap().len();
        g.expire(100);
        assert_eq!(g.statement_for(&t(0)), None, "the lock whose anchor left the ring is gone");
        assert_eq!(g.statement_for(&t(1)), Some(t(0xA1)), "a lock with one step left stands");
        assert!(g.reserve(&[t(0)], &t(0xEE), 900), "the freed tag may be locked to a new payment");
        g.expire(106);
        assert_eq!(g.len(), 2, "only the two locks that outlive step 106 remain");
        let small = std::fs::metadata(&p).unwrap().len();
        assert!(small < full, "the record was rewritten without its dead rows ({small} < {full})");
        drop(g);
        let again = LockGuard::open(p.clone());
        assert!(!again.is_locked());
        assert_eq!(again.len(), 2, "and reads back as the live locks only");
        assert_eq!(again.statement_for(&t(0)), Some(t(0xEE)));
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("lock-guard.tmp"));
    }

    /// ⛔ THE CERTIFICATE'S DOOR (spec §11.7): three validators of equal stake; two of them are two thirds. Accepted: the
    /// two honest locks. Refused, each for its own reason: one lock (below two thirds), the same validator twice, a lock
    /// for another statement, a lock for another expiry, a forged signature, a lock signed for another network, an
    /// expired certificate, a key with no stake standing in for the second validator, and an empty or oversized shape.
    #[test]
    fn a_certificate_is_two_thirds_of_stake_on_one_statement_and_every_forgery_is_refused() {
        let v = crate::pqauth::MlDsaVerifier;
        let keys: Vec<(Vec<u8>, Vec<u8>)> = (0..3).map(|_| crate::pqauth::ml_dsa_keypair()).collect();
        let ids: Vec<[u8; 32]> = keys.iter().map(|(pk, _)| crate::pqauth::pubkey_id(pk)).collect();
        let weight = |id: &[u8; 32]| if ids.contains(id) { 2000u128 } else { 0 };
        let (tags, o0, o1, exp) = (vec![t(1), t(2)], t(3), t(4), 500u64);
        let st = statement_of(&tags, &o0, &o1);
        let lock_over = |i: usize, net: &[u8], st: &[u8; 32], exp: u64| SpendLock {
            pubkey: keys[i].0.clone(),
            statement: *st,
            expiry: exp,
            sig: crate::pqauth::ml_dsa_sign(&lock_msg(net, st, exp), &keys[i].1).expect("signs"),
            round: None,
        };
        let lock = |i: usize| lock_over(i, b"net", &st, exp);
        let cert = |locks: Vec<SpendLock>| LockCertificate { tags: tags.clone(), out0_cm: o0, out1_cm: o1, expiry: exp, locks };
        let no_vote_key = |_: &[u8; 32]| None;
        let check = |c: &LockCertificate| c.verify(b"net", 100, &v, &no_vote_key, &weight, 6000);

        let good = cert(vec![lock(0), lock(1)]);
        assert_eq!(check(&good), Ok(st), "two of three equal validators on one statement are a certificate");
        assert_eq!(LockCertificate::from_wire(&good.to_wire()), Some(good.clone()), "it survives the wire");
        assert_eq!(check(&cert(vec![lock(0), lock(1), lock(2)])), Ok(st), "all three are one too");

        assert_eq!(check(&cert(vec![lock(0)])), Err(CertRefusal::BelowTwoThirds), "⛔ one third passed as a certificate");
        assert_eq!(check(&cert(vec![lock(0), lock(0)])), Err(CertRefusal::DuplicateSigner), "⛔ one validator counted twice");
        let other = statement_of(&tags, &t(9), &o1);
        assert_eq!(
            check(&cert(vec![lock(0), lock_over(1, b"net", &other, exp)])),
            Err(CertRefusal::ForeignLock),
            "⛔ a lock for another statement was counted"
        );
        assert_eq!(
            check(&cert(vec![lock(0), lock_over(1, b"net", &st, exp + 1)])),
            Err(CertRefusal::ForeignLock),
            "⛔ a lock for another expiry was counted"
        );
        let mut forged = lock(1);
        forged.sig[0] ^= 1;
        assert_eq!(check(&cert(vec![lock(0), forged])), Err(CertRefusal::BadSignature), "⛔ a forged signature was counted");
        assert_eq!(
            check(&cert(vec![lock(0), lock_over(1, b"other-net", &st, exp)])),
            Err(CertRefusal::BadSignature),
            "⛔ a lock signed for another network was counted"
        );
        assert_eq!(good.verify(b"net", 500, &v, &no_vote_key, &weight, 6000), Err(CertRefusal::Expired), "⛔ an expired certificate passed");
        // a key with no stake signs a perfectly good lock: it adds nothing
        let (spk, ssk) = crate::pqauth::ml_dsa_keypair();
        let stranger = SpendLock { pubkey: spk, statement: st, expiry: exp, sig: crate::pqauth::ml_dsa_sign(&lock_msg(b"net", &st, exp), &ssk).expect("signs"), round: None };
        assert_eq!(check(&cert(vec![lock(0), stranger])), Err(CertRefusal::BelowTwoThirds), "⛔ a key with no stake made up the two thirds");
        // the same two locks under a certificate that states another spend do not verify for it
        let mut restated = good.clone();
        restated.out0_cm = t(9);
        assert_eq!(check(&restated), Err(CertRefusal::ForeignLock), "⛔ locks for one spend certified another");
        assert_eq!(check(&cert(Vec::new())), Err(CertRefusal::Shape));
        let mut no_tags = good.clone();
        no_tags.tags.clear();
        assert_eq!(check(&no_tags), Err(CertRefusal::Shape));
        let mut longer = good.to_wire();
        longer.push(0);
        assert_eq!(LockCertificate::from_wire(&longer), None, "one certificate, nothing after it");
    }

    #[test]
    fn a_lock_over_no_tags_or_too_many_is_refused_and_a_full_table_signs_nothing_more() {
        let p = tmp("width");
        let mut g = LockGuard::open_with_max(p.clone(), 3);
        assert!(!g.reserve(&[], &t(1), 10), "no tags, nothing to lock");
        let nine: Vec<[u8; 32]> = (0..9u8).map(t).collect();
        assert!(!g.reserve(&nine, &t(1), 10), "more tags than a spend carries");
        assert!(g.is_empty());
        assert!(g.reserve(&[t(1), t(2)], &t(0xA), 10));
        assert!(!g.reserve(&[t(3), t(4)], &t(0xB), 10), "two more rows do not fit a table of three");
        assert_eq!(g.statement_for(&t(3)), None, "and a lock that does not fit binds nothing");
        assert!(g.reserve(&[t(3)], &t(0xC), 10), "one more row fits");
        assert!(g.reserve(&[t(1), t(2)], &t(0xA), 10), "a lock already held needs no room");
        g.expire(10);
        assert!(g.reserve(&[t(3), t(4)], &t(0xB), 20), "lapsed rows make room again");
        let _ = std::fs::remove_file(p);
    }

    /// ⭐ RL3 PIN — A CERTIFICATE OF ROUND LOCKS IS TWO THIRDS OF STAKE, AND EVERY LIE IS REFUSED: three validators each with its own vote
    /// key close one round over the spend's leaf; two of their round locks certify the statement under the chain's vote keys; LYING — a
    /// lock whose fields name another output (they no longer hash to the statement), a round lock that also carries a signature, a voter
    /// with no registered vote key, a lock credited to another validator's id, a lock signed for another network, and a voter id that is
    /// not 32 bytes — each refused; an ML-DSA lock and a round lock count side by side.
    #[test]
    fn rl3_a_certificate_of_round_locks_is_two_thirds_and_every_lie_is_refused() {
        use usdm_decider::vote_sig::{round_leaf, RoundSigner, VoteKey};
        let v = crate::pqauth::MlDsaVerifier;
        let (tags, o0, o1, exp) = ([t(1), t(2)], t(3), t(4), 500u64);
        let st = statement_of(&tags, &o0, &o1);
        let ids: Vec<[u8; 32]> = (0..3u8).map(|i| [0x40 + i; 32]).collect();
        let mut signers: Vec<RoundSigner> = (0..3u8).map(|i| RoundSigner::new(VoteKey::generate([i + 1; 32], 2).expect("a key"), [i + 7; 32])).collect();
        let pks: Vec<usdm_decider::vote_sig::VotePk> = signers.iter().map(RoundSigner::public).collect();
        let vote_key_of = |id: &[u8; 32]| ids.iter().position(|x| x == id).map(|i| pks[i].clone());
        let weight = |id: &[u8; 32]| if ids.contains(id) { 2000u128 } else { 0 };
        let leaf = |net: &[u8]| round_leaf(network_fe(net), &tags, &o0, &o1, exp);
        let round_lock = |i: usize, net: &[u8], signers: &mut Vec<RoundSigner>| {
            let l = signers[i].close_round(&[leaf(net)], 1_000).expect("a round closes").remove(0);
            SpendLock { pubkey: ids[i].to_vec(), statement: st, expiry: exp, sig: Vec::new(), round: Some(RoundProof { tags, out0_cm: o0, out1_cm: o1, lock: l }) }
        };
        let a = round_lock(0, b"net", &mut signers);
        let b = round_lock(1, b"net", &mut signers);
        let cert = |locks: Vec<SpendLock>| LockCertificate { tags: tags.to_vec(), out0_cm: o0, out1_cm: o1, expiry: exp, locks };
        let check = |c: &LockCertificate| c.verify(b"net", 100, &v, &vote_key_of, &weight, 6000);
        assert_eq!(check(&cert(vec![a.clone(), b.clone()])), Ok(st), "two of three round locks certify");
        assert!(a.verifies(b"net", &v, &vote_key_of), "a round lock verifies on its own");
        // LYING round locks
        let mut moved = b.clone();
        if let Some(r) = moved.round.as_mut() {
            r.out0_cm = t(9);
        }
        assert_eq!(check(&cert(vec![a.clone(), moved])), Err(CertRefusal::BadSignature), "⛔ a lock whose fields name another output counted");
        let mut signed_too = b.clone();
        signed_too.sig = vec![1; 8];
        assert!(!signed_too.verifies(b"net", &v, &vote_key_of), "⛔ a round lock carrying a signature verified");
        let no_keys = |_: &[u8; 32]| None;
        assert!(!a.verifies(b"net", &v, &no_keys), "⛔ a round lock verified with no registered vote key");
        let mut stolen = b.clone();
        stolen.pubkey = ids[2].to_vec();
        assert!(!stolen.verifies(b"net", &v, &vote_key_of), "⛔ a lock credited to another validator's id verified");
        let other_net = round_lock(2, b"other-net", &mut signers);
        assert!(!other_net.verifies(b"net", &v, &vote_key_of), "⛔ a lock signed for another network verified");
        let mut long_id = a.clone();
        long_id.pubkey.push(0);
        assert_eq!(long_id.voter(), None, "⛔ a round lock with a 33-byte id named a voter");
        assert_eq!(check(&cert(vec![a.clone(), long_id])), Err(CertRefusal::Shape), "⛔ a lock with no voter counted");
        // an ML-DSA lock and a round lock side by side
        let (mpk, msk) = crate::pqauth::ml_dsa_keypair();
        let mid = crate::pqauth::pubkey_id(&mpk);
        let ml = SpendLock { pubkey: mpk, statement: st, expiry: exp, sig: crate::pqauth::ml_dsa_sign(&lock_msg(b"net", &st, exp), &msk).expect("signs"), round: None };
        let weight2 = |id: &[u8; 32]| if *id == mid || *id == ids[0] { 3000u128 } else { 0 };
        assert_eq!(cert(vec![a, ml]).verify(b"net", 100, &v, &vote_key_of, &weight2, 6000), Ok(st), "an ML-DSA lock and a round lock certify together");
        // RL6: the largest round lock (every element at its widest, the deepest key and round) encodes within the door's bound
        let m = -<usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ONE;
        let widest = SpendLock {
            pubkey: vec![0xff; 32],
            statement: [0xff; 32],
            expiry: u64::MAX,
            sig: Vec::new(),
            round: Some(RoundProof {
                tags: [[0xff; 32]; 2],
                out0_cm: [0xff; 32],
                out1_cm: [0xff; 32],
                lock: usdm_decider::vote_sig::RoundLock {
                    epoch: u32::MAX,
                    root: [m; 8],
                    vote: usdm_decider::vote_sig::Vote {
                        rand: [m; usdm_decider::vote_sig::RAND_LEN],
                        hashes: vec![[m; 8]; usdm_decider::vote_sig::DIMENSION],
                        path: vec![[m; 8]; usdm_decider::vote_sig::MAX_DEPTH],
                    },
                    index: u32::MAX,
                    path: vec![[m; 8]; usdm_decider::vote_sig::ROUND_MAX_DEPTH],
                },
            }),
        };
        assert!(widest.to_wire().len() <= ROUND_LOCK_WIRE_MAX, "⛔ the widest round lock ({} B) passes the door's bound", widest.to_wire().len());
    }
}
