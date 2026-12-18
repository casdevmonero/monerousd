// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ PERFECT-CHAIN B4b — THE KEEPER (docs/PERFECT-CHAIN-B4-DELEGATION-DEEP-AUDIT-20261123.md, layer 5; A-F120).
//!
//! READ why: a node holds 1,536 records (`canon_chain::CANON_RECENT_RECORDS + CANON_SERVE_MARGIN`) and keeps no older
//! history (the O(1) pillar), so a wallet whose carrier falls behind that window could never extend it and its notes could
//! never spend (A-F120). A keeper extends it for the wallet while it is away, from its OWN window, as each epoch closes.
//!
//! * **What it holds:** per enrolled note one carrier over `(nf, keeper_leaf())` (`CanonCarrier::keeper_of`): the note's
//!   nullifier lanes and a domain image, never its leaf, so a keeper never learns which output made the note. Up to
//!   [`KEEPER_KEYS_MAX`] notes, and the last [`KEEPER_FLUSH_EPOCHS`] closed epochs' tags (`EpochRec::without_leaves`).
//! * **What it proves:** every [`KEEPER_FLUSH_EPOCHS`] epochs (or when its wallet asks), ONE epoch-chain leaf per note over
//!   the epochs it holds, merged onto that note's carrier. A note whose epoch tag a held epoch carries was spent: it is
//!   dropped.
//! * **What the wallet does:** fetches the merged proof, relabels it to its own `(nf, leaf)` and merges it onto the carrier
//!   it anchored at enrolment (`CanonCarrier::rejoin`). Its work does not grow with the time away.
//!
//! RESIDUAL, stated (§15, Tachyon's R3): a keeper can compute the note's epoch tags, so it recognises the note's spend,
//! which bounds the note's age. Enrolment is anonymous (onion transport, no account) and a note is enrolled alone.
//! TRUSTLESS: a keeper's proof is verified at the wallet's relabel and merge (a lying keeper's proof is refused); a keeper
//! that stops only stops its own proofs.
//! §9.6 (the two routes): (1) none — not a chain door, nothing it accepts enters a block; (2) ⭐⭐ A-F120 K1: a PROVEN enrolment
//! carries `usdm_agg::absence_u::verify_enrol` — a real note of this chain, made and unspent to its start, whose nullifier is its
//! owner's (`P(nk, cm)`: one note, one nullifier), checked here before a slot is taken; an UNPROVEN one (an entry the proof does not
//! cover yet: a DeFi claim, K1d) is the wallet's statement, held to its own share [`KEEPER_UNPROVEN_MAX`]; (3) no value moves;
//! (4) one slot per id (`key_id(nf)`), an enrolment repeated is the same slot; (5) a constant: [`KEEPER_KEYS_MAX`] slots, one
//! leaf of at most LEAF_EPOCHS epochs per fetch, one enrolment verify behind a work stamp; (6) parity: the serve routes (`/canon/records`) answer from the same window;
//! (7) scale: capacity per keeper is a constant and more keepers serve more notes; (8) (b) a node's service, its outputs
//! (a) proofs the wallet checks.
//! O1-FOOTPRINT-REVIEWED: at most KEEPER_KEYS_MAX carriers (one family proof each) and KEEPER_FLUSH_EPOCHS epochs of tags
//! (≤ 8 × 4 MB), constants; no term in height, spends or notes.
//! cons: ~32 MB of tags and up to 256 carrier proofs (~92 MB) on a node that keeps; one leaf + one merge a note every 8
//! epochs (NOT MEASURED).

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use usdm_agg::absence_ssa::Lanes;
use usdm_agg::epoch_chain::EpochRec;

use crate::canon_carrier_core::{CanonCarrier, EPOCH};

/// Notes one keeper extends at most (a constant: SAFE AT SCALE, more keepers for more notes).
pub const KEEPER_KEYS_MAX: usize = 256;
/// Closed epochs a keeper holds before it proves them for every note (proven `epoch_chain::LEAF_EPOCHS` a leaf).
pub const KEEPER_FLUSH_EPOCHS: usize = 8;

/// ⭐⭐ A-F120 K1 (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md "K1") — A PROVEN NOTE IS KEPT UNTIL IT IS SPENT, NEVER FOR A TERM
/// (pillar 5: money never expires). Its enrolment carries the owner's proof of a real note (`absence_u::verify_enrol`), so a fake costs
/// a real note and no term is needed to clear fakes out; the work stamp before the verify ([`enrol_stamp_pays`], `ENROL_STAMP_BITS`)
/// pays for that one verify, never for time.
pub const ENROL_STAMP_BITS: u32 = 20;

/// Unproven enrolments one keeper holds at most, inside [`KEEPER_KEYS_MAX`]: their spam (each is the wallet's word) can never take a
/// proven note's slot. ⛔ MONEY EXPIRES (K1d, open): an unproven entry — a DeFi claim, whose opening is `br15_audit::claim_leaf_x`, not
/// a note's — still holds its slot for a paid TERM only; its own enrolment proof closes it.
pub const KEEPER_UNPROVEN_MAX: usize = 64;

fn enrol_stamp_preimage(nf: &Lanes, start: &Lanes, next: u64, nonce: u64, network: &crate::hash::Hash32) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"MUSD/keeper-enrol/v2");
    for l in nf.iter().chain(start.iter()) {
        h.update(&p3_field::PrimeField32::as_canonical_u32(l).to_le_bytes());
    }
    h.update(&next.to_le_bytes());
    h.update(network.as_bytes());
    h.update(&nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Does `nonce` pay for a proven enrolment's verify?
#[must_use]
pub fn enrol_stamp_pays(nf: &Lanes, start: &Lanes, next: u64, nonce: u64) -> bool {
    enrol_stamp_pays_on(nf, start, next, nonce, &crate::params::process_network_id())
}

fn enrol_stamp_pays_on(nf: &Lanes, start: &Lanes, next: u64, nonce: u64, network: &crate::hash::Hash32) -> bool {
    crate::mempool::leading_zero_bits(&enrol_stamp_preimage(nf, start, next, nonce, network)) >= ENROL_STAMP_BITS
}

/// The wallet's side: grind a nonce that pays for a proven enrolment's verify.
#[must_use]
pub fn solve_enrol_stamp(nf: &Lanes, start: &Lanes, next: u64) -> u64 {
    solve_enrol_stamp_on(nf, start, next, &crate::params::process_network_id())
}

/// Use the wallet’s payment network. The keeper still checks its own process identity.
#[must_use]
pub fn solve_enrol_stamp_on(nf: &Lanes, start: &Lanes, next: u64, network: &crate::hash::Hash32) -> u64 {
    let mut nonce = 0u64;
    while !enrol_stamp_pays_on(nf, start, next, nonce, network) {
        nonce = nonce.wrapping_add(1);
    }
    nonce
}

/// ⭐ B4 (plan §2.2: "the work is paid as useful work … never from a reserve") — AN UNPROVEN ENROLMENT IS PAID BY THE ENROLLING WALLET, in
/// work: a stamp over the request, `blake3("MUSD/keeper-enrol/v1" ‖ nf ‖ start ‖ next ‖ term ‖ network id ‖ nonce)` with at least
/// [`stamp_bits_required`] leading zero bits, the cost growing with the TERM (epochs) the keeper is asked to hold the note. Nothing
/// moves on chain, so the payment links nothing to the wallet's notes. ⛔ MONEY EXPIRES (K1d): an unproven entry whose term ran out
/// is dropped. A PROVEN note has no term ([`ENROL_STAMP_BITS`]). Bucket watches (K5, open) pay the same term rule.
/// cons: the wallet grinds ~2^bits hashes once per enrolment (2^20 at the default term, NOT MEASURED: about a second).
pub const TERM_DEFAULT: u64 = 4096;
/// The longest term one enrolment may buy.
pub const TERM_MAX: u64 = 1 << 16;

/// Leading zero bits a stamp for `term` epochs needs: 20 at the default term, one more each time the term doubles past it.
#[must_use]
pub fn stamp_bits_required(term: u64) -> u32 {
    let t = term.clamp(1, TERM_MAX);
    20 + (t.div_ceil(TERM_DEFAULT)).next_power_of_two().trailing_zeros()
}

fn stamp_preimage(nf: &Lanes, start: &Lanes, next: u64, term: u64, nonce: u64, network: &crate::hash::Hash32) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"MUSD/keeper-enrol/v1");
    for l in nf.iter().chain(start.iter()) {
        h.update(&p3_field::PrimeField32::as_canonical_u32(l).to_le_bytes());
    }
    h.update(&next.to_le_bytes());
    h.update(&term.to_le_bytes());
    h.update(network.as_bytes());
    h.update(&nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Does `nonce` pay for this enrolment?
#[must_use]
pub fn stamp_pays(nf: &Lanes, start: &Lanes, next: u64, term: u64, nonce: u64) -> bool {
    stamp_pays_on(nf, start, next, term, nonce, &crate::params::process_network_id())
}

fn stamp_pays_on(nf: &Lanes, start: &Lanes, next: u64, term: u64, nonce: u64, network: &crate::hash::Hash32) -> bool {
    term <= TERM_MAX && crate::mempool::leading_zero_bits(&stamp_preimage(nf, start, next, term, nonce, network)) >= stamp_bits_required(term)
}

/// The wallet's side: grind a nonce that pays for this enrolment.
#[must_use]
pub fn solve_stamp(nf: &Lanes, start: &Lanes, next: u64, term: u64) -> u64 {
    solve_stamp_on(nf, start, next, term, &crate::params::process_network_id())
}

/// Use the wallet’s payment network. The keeper still checks its own process identity.
#[must_use]
pub fn solve_stamp_on(nf: &Lanes, start: &Lanes, next: u64, term: u64, network: &crate::hash::Hash32) -> u64 {
    let mut nonce = 0u64;
    while !stamp_pays_on(nf, start, next, term, nonce, network) {
        nonce = nonce.wrapping_add(1);
    }
    nonce
}

#[derive(Default)]
pub struct Keeper {
    keys: HashMap<[u8; 32], CanonCarrier>,
    epochs: VecDeque<EpochRec>,
    /// each UNPROVEN entry's last paid epoch (its enrolment's start epoch + term); a proven note is never here (K1)
    #[allow(clippy::struct_field_names)]
    expires: HashMap<[u8; 32], u64>,
    /// ⭐⭐ A-F120 K3 — each PROVEN note's owner enrolment proof, the end it proves at, and the note's keeper list (onion addresses):
    /// what a hand-off carries. SCALE: at most [`KEEPER_KEYS_MAX`] entries of ≤ 217,088 B + k addresses (≤ 55.6 MB), a constant.
    meta: HashMap<[u8; 32], NoteMeta>,
    /// ⭐⭐ A-F120 K3 — the repair round in flight: per proven note, the fellows that answered HOLDING it since the last flush, and the
    /// notes this keeper finds itself listed for without holding (it pulls their hand-off). Cleared each round; a constant per note.
    holders: HashMap<[u8; 32], Vec<String>>,
    pulls: HashMap<[u8; 32], Vec<String>>,
    /// the pulls asked this round (a hand-off page is adopted only for one of these; replaced at the next round)
    pulling: HashMap<[u8; 32], Vec<String>>,
    /// this node's own onion address (the runtime sets it once its onion is up), so it can tell itself on a list
    own_addr: Option<String>,
}

/// ⭐⭐ A-F120 K3 — what a proven note's keeper holds beside its carrier, so it can hand the note on without its owner.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct NoteMeta {
    pub enrol_proof: Vec<u8>,
    pub enrol_end: Lanes,
    /// the note's keepers, onion addresses in rendezvous order ([`merge_lists`])
    pub list: Vec<String>,
}

/// ⭐⭐ A-F120 K3 — a proven note's hand-off material: `(nf, bucket word, enrolment proof, enrolment end, carrier, end, next record,
/// keeper list)`. `None` for an unknown, unproven or not-yet-proven note.
#[allow(clippy::type_complexity)]
#[must_use]
pub fn hand_off_of(id: &[u8; 32]) -> Option<(Lanes, u64, Vec<u8>, Lanes, Vec<u8>, Lanes, u64, Vec<String>)> {
    let k = lock();
    let c = k.keys.get(id)?;
    let m = k.meta.get(id)?;
    let s = c.slots.first()?;
    Some((s.0, u64::from(p3_field::PrimeField32::as_canonical_u32(&s.2)), m.enrol_proof.clone(), m.enrol_end, c.carrier.clone()?, c.end, c.next_index, m.list.clone()))
}

/// ⭐⭐ A-F120 K3 — merge a keeper list into a held proven note's (`merge_lists`); unknown notes are ignored.
pub fn merge_list(id: &[u8; 32], other: &[String]) {
    let mut k = lock();
    if let Some(m) = k.meta.get_mut(id) {
        m.list = merge_lists(id, &m.list, other);
    }
}

/// ⭐ B7 (plan §2.5, constant shape) — EVERY KEEPER FETCH ANSWERS THIS MANY PROOF BYTES: a 4-byte length, the proof, zeros to the
/// end, so an answer's size never tells a proven note from a pending one or one carrier from another. A carrier proof measured
/// 346,770 B (agg t9); this leaves ~45 KB of room, and a proof past it is not served (fail closed). cons: ~384 KiB a fetch.
pub const KEEPER_PROOF_WIRE: usize = 393_216;

/// The fixed wire form of a fetched proof (`None` past [`KEEPER_PROOF_WIRE`]); an empty proof is a pending answer of the same size.
#[must_use]
pub fn wire_proof(proof: &[u8]) -> Option<Vec<u8>> {
    if proof.len() + 4 > KEEPER_PROOF_WIRE {
        return None;
    }
    let mut out = vec![0u8; KEEPER_PROOF_WIRE];
    out[..4].copy_from_slice(&(proof.len() as u32).to_le_bytes());
    out[4..4 + proof.len()].copy_from_slice(proof);
    Some(out)
}

/// The proof inside a fixed wire form; `None` for a malformed form, an empty slice for a pending answer.
#[must_use]
pub fn unwire_proof(wire: &[u8]) -> Option<&[u8]> {
    if wire.len() != KEEPER_PROOF_WIRE {
        return None;
    }
    let n = u32::from_le_bytes(wire[..4].try_into().ok()?) as usize;
    wire.get(4..4 + n)
}

/// This node's keeper.
pub fn keeper() -> &'static Mutex<Keeper> {
    static K: OnceLock<Mutex<Keeper>> = OnceLock::new();
    K.get_or_init(|| Mutex::new(Keeper::default()))
}

fn lock() -> std::sync::MutexGuard<'static, Keeper> {
    keeper().lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The slot id of a note's nullifier lanes (what a wallet asks by).
#[must_use]
pub fn key_id(nf: &Lanes) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("MUSD/keeper-id/v1");
    for l in nf {
        h.update(&p3_field::PrimeField32::as_canonical_u32(l).to_le_bytes());
    }
    *h.finalize().as_bytes()
}

/// Does this keeper hold any note (so the fold need not build epochs for it)?
#[must_use]
pub fn active() -> bool {
    !lock().keys.is_empty() || !buckets().is_empty()
}

// ───────────────────────────── ⭐⭐ B4 layer 7 — BUCKET WATCHES: notes received while their wallet is away ─────────────────────────────
// docs/PERFECT-CHAIN-B4-DELEGATION-DEEP-AUDIT-20261123.md layer 7. The PAYER of a note (who knows its opening, so its bucket β,
// and where it was made) enrols a watch here on its own connection after a random delay, paying the term in work. At every
// epoch close from the note's creation epoch the keeper keeps the epoch's LIGHT form for bucket β (`EpochRec::bucket_light`:
// the sorted root, the bucket's run of the sorted tree, the creation walk in the creation epoch) — never a tag of the note,
// which only its owner can compute. The returning owner fetches the watch and proves its own carrier from it with the ordinary
// absence step, so a note received while away is covered from birth.
// §9.6: (1) the work stamp; (2) no proof is taken here (the owner's carrier is checked by every node); (3) no value; (4) an
// enrolment is keyed by its own id; (5) bounded: ≤ BUCKET_WATCHES_MAX watches, each ≤ its paid term of light epochs (≈ 1.7 KB an
// epoch); (6) parity with `enrol`'s stamp and term rules; (7) per keeper, constant in the bonded set; (8) (a)/(b): a forged run
// fails its root in the owner's proof, a withheld one costs liveness (three keepers a note).
// RESIDUAL, stated: the watch names the note's creation position and bucket, which its payer already knows; the keeper sees
// ≈ m = 16 tags a bucket an epoch, so a spend is one tag among m, never named.

/// The most watches one keeper holds (each its paid term of light epochs).
pub const BUCKET_WATCHES_MAX: usize = 64;

/// A bucket watch: the note's bucket, its creation (record ordinal, position in the record's leaves), the chain value at its
/// creation epoch's start, its last paid epoch, and the light epochs kept so far (oldest first).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct BucketWatch {
    pub beta: u64,
    /// The note's leaf: checked against its record at the creation epoch's close (a watch naming another position is dropped).
    pub leaf: Lanes,
    pub made: (u64, u32),
    pub g_start: Option<Lanes>,
    pub expires: u64,
    pub epochs: Vec<EpochRec>,
    /// ⭐⭐ U1e-i (d) — the shard whose record made the note (the paying part: the payer's own tag's shard), 0 at one shard. The
    /// creation walk is read from that shard's record alone.
    #[serde(default)]
    pub made_shard: u64,
}

fn buckets() -> std::sync::MutexGuard<'static, HashMap<[u8; 32], BucketWatch>> {
    static B: OnceLock<Mutex<HashMap<[u8; 32], BucketWatch>>> = OnceLock::new();
    B.get_or_init(Default::default).lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A watch's id: what the returning owner recomputes from its own note (its bucket and where it was made).
#[must_use]
pub fn bucket_id(beta: u64, leaf: &Lanes, record: u64, pos: u32) -> [u8; 32] {
    bucket_id_on(beta, leaf, record, pos, &crate::params::process_network_id())
}

/// The recipient watch is bound to the same network as its payment.
#[must_use]
pub fn bucket_id_on(beta: u64, leaf: &Lanes, record: u64, pos: u32, network: &crate::hash::Hash32) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"MUSD/keeper-bucket/v1");
    h.update(&beta.to_le_bytes());
    for l in leaf {
        h.update(&p3_field::PrimeField32::as_canonical_u32(l).to_le_bytes());
    }
    h.update(&record.to_le_bytes());
    h.update(&pos.to_le_bytes());
    h.update(network.as_bytes());
    *h.finalize().as_bytes()
}

fn bucket_stamp_preimage(id: &[u8; 32], term: u64, nonce: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"MUSD/keeper-bucket-stamp/v1");
    h.update(id);
    h.update(&term.to_le_bytes());
    h.update(&nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Does `nonce` pay a watch's term (the same work rule as an enrolment's)?
#[must_use]
pub fn bucket_stamp_pays(id: &[u8; 32], term: u64, nonce: u64) -> bool {
    term <= TERM_MAX && crate::mempool::leading_zero_bits(&bucket_stamp_preimage(id, term, nonce)) >= stamp_bits_required(term)
}

/// The payer's work for a watch's term.
#[must_use]
pub fn solve_bucket_stamp(id: &[u8; 32], term: u64) -> u64 {
    let mut nonce = 0u64;
    while !bucket_stamp_pays(id, term, nonce) {
        nonce = nonce.wrapping_add(1);
    }
    nonce
}

/// ⭐ B4 layer 7 — enrol a watch for the note made at `(record, pos)` in bucket `beta`. Its creation epoch must not have closed
/// yet here (the keeper sees it whole at its close). `Err` when full, unpaid, past width, or too late.
#[allow(clippy::too_many_arguments)]
pub fn enrol_bucket(beta: u64, leaf: Lanes, record: u64, pos: u32, made_shard: u64, newest_close_epoch: Option<u64>, term: u64, nonce: u64) -> Result<[u8; 32], &'static str> {
    if beta >= 1 << usdm_decider::whir_rec_block::BUCKET_BITS || pos as usize >= crate::cover::BLOCK_FIXED_NOTE_COUNT {
        return Err("the bucket or the position is past its width");
    }
    // ⭐⭐ U1e-i (d): a watch is kept only where its epochs can be read here — every shard of the bucket's range (its tags) and its
    // creation shard (its walk) held
    let (k, runs) = scope();
    if !(scope_holds_bucket(k, &runs, beta) && scope_holds_shard(k, &runs, made_shard)) {
        return Err("this keeper does not hold the watch's shards: enrol with one of their custodians");
    }
    let id = bucket_id(beta, &leaf, record, pos);
    if !bucket_stamp_pays(&id, term, nonce) {
        return Err("the watch's term is not paid");
    }
    let first = record / EPOCH as u64;
    if newest_close_epoch.is_some_and(|c| first <= c) {
        return Err("the note's epoch has closed here: a watch is enrolled while its epoch is open");
    }
    let mut b = buckets();
    if b.contains_key(&id) {
        return Ok(id);
    }
    if b.len() >= BUCKET_WATCHES_MAX {
        return Err("this keeper's watches are full: enrol with another");
    }
    b.insert(id, BucketWatch { beta, leaf, made: (record, pos), g_start: None, expires: first + term, epochs: Vec::new(), made_shard });
    Ok(id)
}

/// At an epoch close (its start value `start`, its full records): every watch from its creation epoch keeps the epoch's light
/// form; a watch past its paid term is dropped.
/// ⭐ SOLSTICE SC7 (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC6/SC7") — does a note of bucket `beta` read THIS record of its
/// epoch? At k > 1 an epoch arrives as one record a shard (`EpochRec::tags_shard`, every shard's closes in `shards`); a note reads
/// its TAG shard's (`shard_imt::shard_of_lane0`, the one rule). At one shard there is one record, read by every note.
#[must_use]
pub fn reads(ep: &EpochRec, beta: u64) -> bool {
    // ⭐ U1e-i: the width from the record's view when it carries one (its `shards` list is then empty)
    let k = ep.view.as_ref().map_or_else(|| ep.shards.len().max(1), |v| usize::try_from(v.k).unwrap_or(1).max(1));
    // ⭐ U1: the keeper holds the note's 13-bit BUCKET (its range and privacy set, never the key word). Up to 2^13 shards a bucket
    // lies in one shard; past it the bucket's range is refined over 2^(log k − 13) shards by the key word's refining bits, and the
    // keeper reads every one of them (it does not know which holds the note's tag).
    let log = k.trailing_zeros();
    let top = log.min(usdm_decider::whir_rec_block::BUCKET_BITS);
    let lane0 = beta << usdm_decider::whir_rec_block::BUCKET_SHIFT;
    usdm_agg::shard_imt::shard_of_lane0(lane0, top) as u64 == ep.tags_shard >> (log - top)
}

/// The same close can arrive from a fold, a shard request and a
/// restored window. Keep one copy per (epoch, tag shard) in the bounded
/// book. Exact repeats do nothing, including a delayed repeat after a
/// newer close. A conflicting close invalidates the unproven suffix,
/// never the last proven carrier. The next refill can supply it again.
fn remember_closed_epoch(epochs: &mut VecDeque<EpochRec>, ep: EpochRec) -> bool {
    if let Some(held) = epochs.iter().rev().find(|e| e.epoch == ep.epoch && e.tags_shard == ep.tags_shard) {
        if held != &ep {
            epochs.retain(|e| e.epoch < ep.epoch);
        }
        return false;
    }
    if epochs.back().is_some_and(|b| b.epoch != ep.epoch && b.epoch.checked_add(1) != Some(ep.epoch)) {
        epochs.clear();
    }
    epochs.push_back(ep);
    true
}

/// The distinct epochs a sequence of records holds (k records an epoch at k > 1).
fn epochs_held(eps: &VecDeque<EpochRec>) -> usize {
    let mut n = 0;
    let mut last = None;
    for e in eps {
        if last != Some(e.epoch) {
            n += 1;
            last = Some(e.epoch);
        }
    }
    n
}

/// ⭐ SC7 — a closed epoch at k > 1, every shard's record of it at once (shard j at j): each bucket watch takes its TAG shard's run
/// and, in its creation epoch, the walk from the shard whose records made its note (`records_shard`). One shard: [`bucket_on_epoch`].
pub fn bucket_on_epochs(eps: &[EpochRec], start: &Lanes) {
    if eps.len() <= 1 {
        if let Some(ep) = eps.first() {
            bucket_on_epoch(ep, start);
        }
        return;
    }
    let e = eps[0].epoch;
    let mut b = buckets();
    b.retain(|_, w| e < w.expires);
    // ⭐⭐ U1e-i (d): the creation walk from the watch's own creation shard's record (the paying part's), never another's
    let made_in = |w: &BucketWatch| -> Option<(usize, usize, usize)> {
        let (r, p) = ((w.made.0 % EPOCH as u64) as usize, w.made.1 as usize);
        eps.iter().position(|ep| ep.records_shard == w.made_shard && ep.records.get(r).and_then(|x| x.get(p)) == Some(&w.leaf)).map(|j| (j, r, p))
    };
    b.retain(|_, w| e != w.made.0 / EPOCH as u64 || made_in(w).is_some());
    for w in b.values_mut() {
        let first = w.made.0 / EPOCH as u64;
        if e < first || w.epochs.last().is_some_and(|l| l.epoch >= e) {
            continue;
        }
        if e == first {
            w.g_start = Some(*start);
        } else if w.epochs.last().is_none_or(|l| l.epoch + 1 != e) {
            continue;
        }
        let Some(tags) = eps.iter().find(|ep| reads(ep, w.beta)) else { continue };
        let Some(mut light) = tags.bucket_light(w.beta, None) else { continue };
        if e == first {
            let Some((j, r, p)) = made_in(w) else { continue };
            let Some(walk) = usdm_agg::span_chain::tail_path(&eps[j].records, r, p) else { continue };
            if let Some(l) = light.light.as_mut() {
                l.walk = Some(walk);
            }
            light.records_shard = eps[j].tags_shard;
            // ⭐⭐ U1e-i (d): the light epoch's view names the creation shard too (the leaf walks its W into the combined W): both
            // records' views are of the one combined close, so the creation side joins the tags side
            if let (Some(v), Some(side)) = (light.view.as_mut(), eps[j].view.as_ref().and_then(|x| x.side(eps[j].tags_shard)).cloned()) {
                if v.side(side.shard).is_none() {
                    v.sides.push(side);
                }
            }
        }
        w.epochs.push(light);
    }
}

pub fn bucket_on_epoch(ep: &EpochRec, start: &Lanes) {
    let mut b = buckets();
    b.retain(|_, w| ep.epoch < w.expires);
    // a watch whose stated position does not hold its leaf at its creation epoch's close is no note's: dropped
    b.retain(|_, w| {
        let first = w.made.0 / EPOCH as u64;
        ep.epoch != first || ep.records.get((w.made.0 % EPOCH as u64) as usize).and_then(|r| r.get(w.made.1 as usize)) == Some(&w.leaf)
    });
    for w in b.values_mut() {
        let first = w.made.0 / EPOCH as u64;
        if ep.epoch < first || w.epochs.last().is_some_and(|l| l.epoch >= ep.epoch) {
            continue;
        }
        if ep.epoch == first {
            w.g_start = Some(*start);
        } else if w.epochs.last().is_none_or(|l| l.epoch + 1 != ep.epoch) {
            continue; // a gap: this watch cannot continue past it here (its owner asks another keeper)
        }
        let walk = (ep.epoch == first).then(|| ((w.made.0 % EPOCH as u64) as usize, w.made.1 as usize));
        if let Some(light) = ep.bucket_light(w.beta, walk) {
            w.epochs.push(light);
        }
    }
}

/// ⭐ B4 layer 7 — what a returning owner fetches: the watch's start value and light epochs, postcard (`None` unknown or not
/// yet started).
#[must_use]
pub fn bucket_fetch(beta: u64, leaf: &Lanes) -> Option<Vec<u8>> {
    let b = buckets();
    let w = b.values().filter(|w| w.beta == beta && w.leaf == *leaf && w.g_start.is_some()).max_by_key(|w| w.epochs.len())?;
    postcard::to_allocvec(&(w.g_start?, &w.epochs)).ok()
}

fn buckets_path(snapshot: &std::path::Path) -> std::path::PathBuf {
    snapshot.with_extension("buckets")
}

/// ⭐⭐ U1e-i — THE KEEPER IS SHARD-SCOPED: the width and the shards this node holds (shard 0 and its custodied rings), set by the
/// node each time it hands the keeper a closed epoch (`Node::keeper_epochs_at`). `None` (one shard, or custody off before any
/// epoch): every note's shard is held. SCALE: the held shards only (a node's custody share, constant in the width).
fn custody() -> &'static Mutex<Option<(u64, std::collections::BTreeSet<u64>)>> {
    static C: OnceLock<Mutex<Option<(u64, std::collections::BTreeSet<u64>)>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

/// ⭐⭐ U1e-i (c) — THE VIEWS THIS KEEPER WAITS FOR: settled epoch closes whose combined close this node does not hold (custody on:
/// it holds its custodied shards' closes alone), and the views of its held shards as peers answer them (`/canon/view`'s peer form,
/// the forward ask's route 3). Bounded: [`VIEW_WANTS_MAX`] closes, their held shards' views; a view older than the oldest wanted
/// close leaves. A wrong view only makes the keeper's proof step a wrong G, which the wallet's rejoin and every door refuse.
pub const VIEW_WANTS_MAX: usize = 8;

#[derive(Default)]
struct ViewBook {
    /// the settled closes waiting, oldest first
    wants: VecDeque<u64>,
    /// `(epoch, shard)` → a peer's view of that epoch's combined close naming that shard
    views: std::collections::BTreeMap<(u64, u64), usdm_agg::span_chain::ShardView>,
    /// epoch → the combined close before it (its start), as the view's peer served it
    starts: std::collections::BTreeMap<u64, Lanes>,
}

fn views() -> std::sync::MutexGuard<'static, ViewBook> {
    static V: OnceLock<Mutex<ViewBook>> = OnceLock::new();
    V.get_or_init(Default::default).lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The settled close `close` waits for its views (once; the oldest leave past the bound).
pub fn want_views(close: u64) {
    let mut v = views();
    if !v.wants.contains(&close) {
        v.wants.push_back(close);
        while v.wants.len() > VIEW_WANTS_MAX {
            v.wants.pop_front();
        }
    }
    let lo = v.wants.front().map_or(0, |c| c / EPOCH as u64);
    v.views.retain(|(e, _), _| *e >= lo);
    v.starts.retain(|e, _| *e >= lo);
}

/// The closes waiting for views, oldest first.
#[must_use]
pub fn wanted_closes() -> Vec<u64> {
    views().wants.iter().copied().collect()
}

/// A close's views arrived and its epoch was handed over: it waits no more.
pub fn views_done(close: u64) {
    views().wants.retain(|c| *c != close);
}

/// A peer's view of epoch `e`'s combined close for shard `s` and that epoch's start (kept only while the epoch is wanted and the
/// view names `s` and holds).
pub fn put_view(e: u64, s: u64, view: usdm_agg::span_chain::ShardView, start: Lanes) {
    let mut v = views();
    if v.wants.iter().any(|c| c / EPOCH as u64 == e) && view.side(s).is_some() && view.holds() {
        v.views.insert((e, s), view);
        v.starts.insert(e, start);
    }
}

/// The held view of epoch `e` for shard `s`, and the epoch's start.
#[must_use]
pub fn view_of(e: u64, s: u64) -> Option<(usdm_agg::span_chain::ShardView, Lanes)> {
    let v = views();
    Some((v.views.get(&(e, s))?.clone(), *v.starts.get(&e)?))
}

/// Set the width and the shards this node holds (`Node::keeper_epochs_at`).
pub fn set_custody(k: u64, held: Vec<u64>) {
    *custody().lock().unwrap_or_else(std::sync::PoisonError::into_inner) = (k > 1).then(|| (k, held.into_iter().collect()));
}

/// ⭐⭐ U1e-i (d) — THIS KEEPER'S SCOPE as a wallet reads it before it enrols: the width and the shards held as RUNS `(first,
/// count)` (shard 0 and a custody run make ≤ 3 runs), so a wallet picks keepers that hold its note's shard without naming it to
/// any of them. Public node metadata (the custody run is a public function of the node's onion, `custody_run_of_onion`).
/// `(1, [(0, 1)])` at one shard. SCALE: a constant number of runs, whatever the width.
#[must_use]
pub fn scope() -> (u64, Vec<(u64, u64)>) {
    let c = custody().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((k, held)) = c.as_ref() else { return (1, vec![(0, 1)]) };
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &s in held {
        match runs.last_mut() {
            Some((a, n)) if *a + *n == s => *n += 1,
            _ => runs.push((s, 1)),
        }
    }
    (*k, runs)
}

/// The tag shard of a note's KEY WORD `word` among `k` (the one rule, `epoch_chain::shard_of_bucket` / `shard_imt::shard_of_lane0`).
#[must_use]
pub fn word_shard(word: u64, k: u64) -> u64 {
    usdm_agg::epoch_chain::shard_of_bucket(word, usize::try_from(k.max(1)).unwrap_or(1))
}

/// Does a scope `(k, runs)` hold the tag shard of the note whose key word is `word` (the one rule [`custodies_word`] applies here)?
#[must_use]
pub fn scope_holds(k: u64, runs: &[(u64, u64)], word: u64) -> bool {
    if k <= 1 {
        return true;
    }
    let s = word_shard(word, k);
    runs.iter().any(|&(a, n)| s >= a && s < a.saturating_add(n))
}

/// Does a scope hold shard `s` (any shard at one shard)?
#[must_use]
pub fn scope_holds_shard(k: u64, runs: &[(u64, u64)], s: u64) -> bool {
    k <= 1 || runs.iter().any(|&(a, n)| s >= a && s < a.saturating_add(n))
}

/// Does a scope hold every shard a BUCKET WATCH of 13-bit bucket `bucket` reads ([`reads`]' range: one shard up to 2^13, the
/// bucket's refinement past it — a constant range a bucket, never the width)?
#[must_use]
pub fn scope_holds_bucket(k: u64, runs: &[(u64, u64)], bucket: u64) -> bool {
    if k <= 1 {
        return true;
    }
    let log = k.trailing_zeros();
    let top = log.min(usdm_decider::whir_rec_block::BUCKET_BITS);
    let lane0 = bucket << usdm_decider::whir_rec_block::BUCKET_SHIFT;
    let first = (usdm_agg::shard_imt::shard_of_lane0(lane0, top) as u64) << (log - top);
    (first..first + (1u64 << (log - top))).all(|s| scope_holds_shard(k, runs, s))
}

/// Does this node hold the tag shard of the note whose key word is `word`? A keeper proves a note only from rings it holds, so
/// it enrols only such notes.
#[must_use]
pub fn custodies_word(word: u64) -> bool {
    let (k, runs) = scope();
    scope_holds(k, &runs, word)
}

/// ⭐⭐ U1e-i (A-F137) — does an enrolled note whose key word is `word` read THIS record of its epoch: its tag shard's (the epoch
/// leaf's own rule, so the keeper proves over the record the leaf walks). [`reads`] is the BUCKET WATCH's rule (a 13-bit bucket,
/// every shard of its range).
#[must_use]
pub fn reads_word(ep: &EpochRec, word: u64) -> bool {
    let k = ep.view.as_ref().map_or_else(|| ep.shards.len().max(1) as u64, |v| v.k.max(1));
    k <= 1 || word_shard(word, k) == ep.tags_shard
}

/// Enrol a note: its nullifier lanes and the wallet's carrier end `start` at an epoch close (`next_index` its next record).
/// `Err` when full, misaligned, or starting at an epoch this keeper can no longer see.
/// ⭐ B4 layer 7: `bucket` is the note's KEY WORD (⛔ A-F137: since U1g' an entry's β is the 24-bit word, `whir_rec_block::
/// seed_key_word` of its seed, and the wallet sends that; a 13-bit check refused every word past 2^13): its tags are keyed under
/// it, the form its gate publishes, so the keeper computes the same keys its proof needs. It adds nothing past R3 (the keeper
/// already holds `nf` and recognises the note's spend); bucket watches keep the 13-bit bucket ([`enrol_bucket`]).
/// ⭐⭐ A-F120 K1: `proof` is the owner's enrolment proof (`absence_u::prove_enrol`, its statement `(nf, start, β)`): verified here
/// (after the cheap checks and its work stamp, never under the book's lock), and a proven note is kept until it is SPENT. `None` is
/// the unproven form (K1d: an entry the proof does not cover yet), held to [`KEEPER_UNPROVEN_MAX`] and for its paid `term` only.
#[allow(clippy::too_many_arguments)]
pub fn enrol(nf: Lanes, bucket: u64, start: Lanes, next_index: u64, newest_close_epoch: Option<u64>, proof: Option<&[u8]>, term: u64, nonce: u64) -> Result<[u8; 32], &'static str> {
    if bucket >= 1 << usdm_decider::whir_rec_block::KEY_WORD_BITS {
        return Err("the key word is past its width");
    }
    if next_index % EPOCH as u64 != 0 {
        return Err("a keeper starts at an epoch close");
    }
    let paid = match proof {
        Some(_) => enrol_stamp_pays(&nf, &start, next_index, nonce),
        None => stamp_pays(&nf, &start, next_index, term, nonce),
    };
    if !paid {
        return Err("the enrolment's work stamp does not pay for it");
    }
    // ⭐⭐ U1e-i: only a note whose shard this node holds (a custodian of it extends it from its own ring)
    if !custodies_word(bucket) {
        return Err("this keeper does not hold the note's shard: enrol with one of its custodians");
    }
    let id = key_id(&nf);
    {
        let k = lock();
        if k.keys.contains_key(&id) && (proof.is_none() || !k.expires.contains_key(&id)) {
            return Ok(id); // the same slot (a proven enrolment below lifts an unproven slot's term)
        }
    }
    // ⭐⭐ A-F120 K1 — a real note, owned, made and unspent to `start`: one wrapper-sized verify, outside the lock
    if let Some(p) = proof {
        let beta = <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::from_u64(bucket);
        // ⭐⭐ A-F120 K1d: a note's opening or a DeFi claim's (each its own program; at most two verifies behind the work stamp)
        if !enrolment_holds(p, &nf, &start, beta) {
            return Err("the enrolment's proof of a real note does not verify");
        }
    }
    let mut k = lock();
    if k.keys.contains_key(&id) {
        if let Some(p) = proof {
            k.expires.remove(&id); // proven now: kept until spent
            k.meta.entry(id).or_insert_with(|| NoteMeta { enrol_proof: p.to_vec(), enrol_end: start, list: Vec::new() });
        }
        return Ok(id);
    }
    if k.keys.len() >= KEEPER_KEYS_MAX {
        return Err("this keeper is full: enrol with another");
    }
    if proof.is_none() && k.expires.len() >= KEEPER_UNPROVEN_MAX {
        return Err("this keeper's unproven share is full: enrol with a proof or with another keeper");
    }
    // its first epoch must be one this keeper still holds or the next to close
    let first = next_index / EPOCH as u64;
    let lo = k.epochs.front().map(|e| e.epoch);
    let next_close = newest_close_epoch.map_or(0, |e| e + 1);
    if first > next_close || lo.is_some_and(|lo| first < lo) || (lo.is_none() && first < next_close) {
        return Err("this keeper does not hold the epochs from that start: enrol from a recent epoch close");
    }
    k.keys.insert(id, CanonCarrier::keeper_of(nf, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::from_u64(bucket), start, next_index));
    match proof {
        None => {
            k.expires.insert(id, first + term);
        }
        // ⭐⭐ A-F120 K3: the owner's proof stays beside the note, so this keeper can hand it on without its owner
        Some(p) => {
            k.meta.insert(id, NoteMeta { enrol_proof: p.to_vec(), enrol_end: start, list: Vec::new() });
        }
    }
    Ok(id)
}

// ───────────── ⭐⭐ A-F120 K3 — A NOTE'S KEEPERS REPAIR THEIR OWN SET (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md "K3") ─────────────
// BORROWED: replicated storage's repair (Dynamo's preference list and hand-off, Cassandra's anti-entropy). The pure rules here; the
// fellow asks ride the node's transport (a bulk ask kind and an answer tag, `node_runtime.rs`), never the wallet-facing HTTP routes.

/// Keepers a proven note is held by: the set K3 restores (the wallet's `KEEPERS_PER_NOTE`).
pub const KEEPERS_A_NOTE: usize = 3;

/// The rendezvous rank of keeper `addr` (an onion address) for the note `id`: lower is first. One rule for every keeper of the note.
#[must_use]
pub fn rendezvous(id: &[u8; 32], addr: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("MUSD/keeper-repair/v1");
    h.update(id);
    h.update(addr.as_bytes());
    *h.finalize().as_bytes()
}

/// MERGE two keepers' lists of one note (a partition makes them diverge): their union in rendezvous order, each address once.
#[must_use]
pub fn merge_lists(id: &[u8; 32], a: &[String], b: &[String]) -> Vec<String> {
    let mut out: Vec<String> = a.iter().chain(b).cloned().collect();
    out.sort_by_key(|x| rendezvous(id, x));
    out.dedup();
    out
}

/// Does keeper `me` keep note `id`? It drops the note only once [`KEEPERS_A_NOTE`] keepers ranked BEFORE it (in rendezvous order)
/// answered holding it, so repeated partitions never grow a note's set past k for long and a drop never takes it below k.
#[must_use]
pub fn stays(id: &[u8; 32], me: &str, holding: &[String]) -> bool {
    let mine = rendezvous(id, me);
    holding.iter().filter(|a| a.as_str() != me && rendezvous(id, a) < mine).count() < KEEPERS_A_NOTE
}

/// The node to hand note `id` to when fewer than [`KEEPERS_A_NOTE`] keepers answer holding it: the first of `known` (the nodes this
/// keeper knows that hold the note's shard) in rendezvous order that is not on `list`. `None` when every known node is listed.
#[must_use]
pub fn next_adopter(id: &[u8; 32], list: &[String], known: &[String]) -> Option<String> {
    let mut k: Vec<&String> = known.iter().filter(|x| !list.contains(x)).collect();
    k.sort_by_key(|x| rendezvous(id, x));
    k.first().map(|x| (*x).clone())
}

/// ⭐⭐ A-F120 K1 + K1d — does `proof` show a real entry, owned, made and unspent to `end`, whose nullifier is `nf`: a NOTE's opening
/// (`absence_u::verify_enrol`) or a DeFi CLAIM's or Earn position's (`absence_u::verify_enrol_claim`)? Each is its own laid program.
fn enrolment_holds(proof: &[u8], nf: &Lanes, end: &Lanes, beta: usdm_decider::hiding_decider::Fa4) -> bool {
    usdm_agg::absence_u::verify_enrol(proof, crate::canon_chain::SPEND_SHAPE, nf, end, beta)
        || usdm_agg::absence_u::verify_enrol_claim(proof, crate::canon_chain::SPEND_SHAPE, nf, end, beta)
}

/// ⭐⭐ A-F120 K3 — ADOPT a proven note a fellow keeper hands on: the owner's enrolment proof (`absence_u::verify_enrol` at the
/// enrolment's end `enrol_end`) and the fellow's carrier over `(nf, keeper_leaf(), β)` from `enrol_end` to `end` (its bit false at
/// both, `absence_u::verify` at `SPEND_SHAPE`), `next_index` the record after `end`. Both are checked here; the note then continues
/// from `end` as the fellow would have, with no term. §9.6: (1) none, no chain door; (2) the two proofs; (3) no value moves; (4) one
/// slot per id; (5) two verifies, the caller's work stamp before them; (6) parity with [`enrol`]: the same stamp, shard and window
/// rules; (7) a constant per note; (8) (a) — a lying fellow's carrier or enrolment does not verify.
#[allow(clippy::too_many_arguments)]
pub fn adopt(nf: Lanes, bucket: u64, enrol_proof: &[u8], enrol_end: Lanes, carrier: &[u8], end: Lanes, next_index: u64, newest_close_epoch: Option<u64>) -> Result<[u8; 32], &'static str> {
    if bucket >= 1 << usdm_decider::whir_rec_block::KEY_WORD_BITS || next_index % EPOCH as u64 != 0 {
        return Err("the key word is past its width, or the carrier does not end at an epoch close");
    }
    if !custodies_word(bucket) {
        return Err("this keeper does not hold the note's shard");
    }
    let id = key_id(&nf);
    if lock().keys.contains_key(&id) {
        return Ok(id);
    }
    let beta = <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::from_u64(bucket);
    if !enrolment_holds(enrol_proof, &nf, &enrol_end, beta) {
        return Err("the handed note's enrolment proof does not verify");
    }
    let list = usdm_agg::absence_u::list_digest(&[(nf, usdm_agg::absence_u::keeper_leaf(), beta)]);
    if !usdm_agg::absence_u::verify(carrier, crate::canon_chain::SPEND_SHAPE, &list, &enrol_end, &[false], &end, &[false]) {
        return Err("the handed keeper carrier does not verify from the enrolment's end");
    }
    let mut k = lock();
    if k.keys.contains_key(&id) {
        return Ok(id);
    }
    if k.keys.len() >= KEEPER_KEYS_MAX {
        return Err("this keeper is full: hand it to the next");
    }
    let first = next_index / EPOCH as u64;
    let lo = k.epochs.front().map(|e| e.epoch);
    let next_close = newest_close_epoch.map_or(0, |e| e + 1);
    if first > next_close || lo.is_some_and(|lo| first < lo) || (lo.is_none() && first < next_close) {
        return Err("this keeper does not hold the epochs from the handed carrier's end");
    }
    let mut c = CanonCarrier::keeper_of(nf, beta, end, next_index);
    c.carrier = Some(carrier.to_vec());
    k.keys.insert(id, c);
    k.meta.insert(id, NoteMeta { enrol_proof: enrol_proof.to_vec(), enrol_end, list: Vec::new() });
    Ok(id)
}

// ───────────── ⭐⭐ A-F120 K3 — THE REPAIR PROTOCOL ON THE NODE'S TRANSPORT (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md "THE WIRE
// PROTOCOL") ─────────────
// op 0 `[52][0][id][postcard list]`: "here is note id's list; do you hold it?" → `KEEPANS1 ‖ 0 ‖ id ‖ holding ‖ postcard (answerer, list)`.
// op 2 `[52][2][id]`: "hand me note id" → `KEEPANS1 ‖ 2 ‖ id ‖ 1 ‖ postcard HandOff` from a holder, `KEEPANS1 ‖ 2 ‖ id ‖ 0` otherwise.
// A hand-off is never pushed (≈ 0.6 MB): a node that finds ITSELF on a note's list without holding it pulls it, and `adopt` verifies it.
// O1-INFINITY-REVIEWED: every store here is bounded by fixed constants, never by notes, spends or height — `holders` only for notes
// this keeper holds (≤ KEEPER_KEYS_MAX = 256) with ≤ KEEPER_LIST_MAX = 8 addresses each; `pulls` ≤ KEEPER_PULLS_MAX = 16 notes,
// refused past it (a forged op 0 naming this node for made-up ids fills at most 16 slots, each cleared at its round).

/// The keeper repair protocol's bulk ask kind (46 is lane o1's LOCK_OWN; claimed on the bus 2026-12-02).
pub const BULK_REQ_KIND_KEEPER: u8 = 52;
/// The answer page tag of a keeper repair ask.
pub const KEEPER_ANSWER_TAG: &[u8; 8] = b"KEEPANS1";
const OP_HOLD: u8 = 0;
const OP_PULL: u8 = 2;
/// Addresses a note's list carries at most, each at most [`KEEPER_ADDR_MAX`] bytes: constants (the wallet sends k; repairs add
/// adopters; `stays` drops the surplus).
pub const KEEPER_LIST_MAX: usize = 8;
pub const KEEPER_ADDR_MAX: usize = 128;
/// Notes this keeper pulls at once (it is listed for them without holding them): a constant, refused past it, cleared each round.
pub const KEEPER_PULLS_MAX: usize = 16;

/// One proven note's hand-off page body ([`hand_off_of`] as a value).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct HandOff {
    pub nf: Lanes,
    pub bucket: u64,
    pub enrol_proof: Vec<u8>,
    pub enrol_end: Lanes,
    pub carrier: Vec<u8>,
    pub end: Lanes,
    pub next_index: u64,
    pub list: Vec<String>,
}

fn bounded(list: Vec<String>) -> Vec<String> {
    list.into_iter().filter(|a| !a.is_empty() && a.len() <= KEEPER_ADDR_MAX).take(KEEPER_LIST_MAX).collect()
}

/// This node's own onion address, set by the runtime once its onion is published.
pub fn set_own_addr(addr: &str) {
    lock().own_addr = Some(addr.to_string());
}

/// Is `req` a keeper repair ask (exact shapes: op 0 with a list, op 2 of exactly 34 bytes)?
#[must_use]
pub fn is_ask(req: &[u8]) -> bool {
    req.first() == Some(&BULK_REQ_KIND_KEEPER) && ((req.get(1) == Some(&OP_HOLD) && req.len() > 34) || (req.get(1) == Some(&OP_PULL) && req.len() == 34))
}

fn ask_hold(id: &[u8; 32], list: &[String]) -> Vec<u8> {
    let mut a = vec![BULK_REQ_KIND_KEEPER, OP_HOLD];
    a.extend_from_slice(id);
    a.extend(postcard::to_allocvec(list).unwrap_or_default());
    a
}

fn ask_pull(id: &[u8; 32]) -> Vec<u8> {
    let mut a = vec![BULK_REQ_KIND_KEEPER, OP_PULL];
    a.extend_from_slice(id);
    a
}

fn answer(op: u8, id: &[u8; 32], flag: bool, body: &[u8]) -> Vec<u8> {
    let mut p = KEEPER_ANSWER_TAG.to_vec();
    p.push(op);
    p.extend_from_slice(id);
    p.push(u8::from(flag));
    p.extend_from_slice(body);
    p
}

/// ⭐⭐ A-F120 K3 — serve one keeper repair ask (the runtime's bulk arm for kind 52): its answer page. §9.6: (1) none, no chain door;
/// (2) nothing is admitted here — an op 0 list only merges into a note this keeper already holds, or names this node for a pull whose
/// page `adopt` verifies; (3) no value moves; (4) one list a note, one pull a note a round; (5) bounded: a list of ≤ 8 addresses of
/// ≤ 128 B, ≤ 16 pending pulls, a hand-off page of one proven note; (6) parity with `/keeper/fetch` (the same note material, by the
/// same id); (7) per note a constant; (8) (a): what a pull receives is checked by two proofs.
#[must_use]
pub fn serve(req: &[u8]) -> Vec<u8> {
    let Some(id) = req.get(2..34).and_then(|x| <[u8; 32]>::try_from(x).ok()) else { return Vec::new() };
    match req.get(1) {
        Some(&OP_HOLD) => {
            let list = bounded(postcard::from_bytes::<Vec<String>>(&req[34..]).unwrap_or_default());
            let mut k = lock();
            let me = k.own_addr.clone().unwrap_or_default();
            let holding = k.keys.contains_key(&id) && k.meta.contains_key(&id);
            if holding {
                if let Some(m) = k.meta.get_mut(&id) {
                    m.list = bounded(merge_lists(&id, &m.list, &list));
                }
            } else if !me.is_empty() && list.contains(&me) && (k.pulls.contains_key(&id) || k.pulls.len() < KEEPER_PULLS_MAX) {
                k.pulls.insert(id, list.clone()); // listed but not holding: pull it at the next round (≤ KEEPER_PULLS_MAX)
            }
            let mine = k.meta.get(&id).map(|m| m.list.clone()).unwrap_or_default();
            answer(OP_HOLD, &id, holding, &postcard::to_allocvec(&(me, mine)).unwrap_or_default())
        }
        Some(&OP_PULL) => match hand_off_of(&id) {
            Some((nf, bucket, enrol_proof, enrol_end, carrier, end, next_index, list)) => {
                let h = HandOff { nf, bucket, enrol_proof, enrol_end, carrier, end, next_index, list };
                answer(OP_PULL, &id, true, &postcard::to_allocvec(&h).unwrap_or_default())
            }
            None => answer(OP_PULL, &id, false, &[]),
        },
        _ => Vec::new(),
    }
}

/// ⭐⭐ A-F120 K3 — an answer page to one of this keeper's repair asks (`KEEPANS1 ‖ …`): an op-0 answer for a note this keeper HOLDS
/// records its sender as a holder and merges its list (any other id is ignored: nothing is stored for it); an op-2 page is ADOPTED
/// only through [`adopt`]'s two verifies. `newest_close_epoch` as for [`enrol`].
pub fn on_answer(page: &[u8], newest_close_epoch: Option<u64>) {
    let Some(rest) = page.strip_prefix(KEEPER_ANSWER_TAG.as_slice()) else { return };
    let (Some(&op), Some(id), Some(&flag)) = (rest.first(), rest.get(1..33).and_then(|x| <[u8; 32]>::try_from(x).ok()), rest.get(33)) else { return };
    let body = &rest[34..];
    match op {
        OP_HOLD => {
            let Ok((who, list)) = postcard::from_bytes::<(String, Vec<String>)>(body) else { return };
            let mut k = lock();
            let Some(m) = k.meta.get_mut(&id) else { return };
            m.list = bounded(merge_lists(&id, &m.list, &bounded(list)));
            if flag == 1 && !who.is_empty() && who.len() <= KEEPER_ADDR_MAX {
                let h = k.holders.entry(id).or_default();
                if !h.contains(&who) && h.len() < KEEPER_LIST_MAX {
                    h.push(who);
                }
            }
        }
        OP_PULL if flag == 1 => {
            if !lock().pulling.contains_key(&id) {
                return; // a hand-off this keeper did not ask for this round
            }
            let Ok(h) = postcard::from_bytes::<HandOff>(body) else { return };
            if key_id(&h.nf) != id {
                return; // a page for another note than the one asked
            }
            if adopt(h.nf, h.bucket, &h.enrol_proof, h.enrol_end, &h.carrier, h.end, h.next_index, newest_close_epoch).is_ok() {
                let mut k = lock();
                k.pulling.remove(&id);
                k.pulls.remove(&id);
                if let Some(m) = k.meta.get_mut(&id) {
                    m.list = bounded(merge_lists(&id, &m.list, &bounded(h.list)));
                }
            }
        }
        _ => {}
    }
}

/// ⭐⭐ A-F120 K3 — ONE REPAIR ROUND (the runtime calls it at each flush and sends every ask with `mix_request_to`): for every
/// proven note, the last round's holders decide — a keeper not among the first k holders in rendezvous order DROPS the note
/// ([`stays`]); a note fewer than k answered holding gets [`next_adopter`] (from `known`, the onion addresses the runtime knows hold
/// the note's shard) added to its list; then op 0 to every other listed keeper, and op 2 to the listed keepers of each pending pull.
/// The round's holders are cleared (the expiry that does the work: a fellow silent for one round is not counted, so the note is
/// handed on within one flush of a death; a partition's surplus is dropped by `stays` once it heals).
pub fn repair_asks(known_for: &dyn Fn(u64) -> Vec<String>) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut k = lock();
    let me = k.own_addr.clone().unwrap_or_default();
    if me.is_empty() {
        return out; // no onion yet: no repair this round
    }
    let ids: Vec<[u8; 32]> = k.meta.keys().copied().collect();
    for id in ids {
        let mut held: Vec<String> = k.holders.remove(&id).unwrap_or_default();
        held.push(me.clone());
        if !stays(&id, &me, &held) {
            k.keys.remove(&id);
            k.meta.remove(&id);
            continue;
        }
        // short of k: the note's key word picks its shard's known nodes (`known_for`: the runtime's subnet of that shard)
        let known = if held.len() < KEEPERS_A_NOTE {
            let word = k.keys.get(&id).and_then(|c| c.slots.first()).map_or(0, |s| u64::from(p3_field::PrimeField32::as_canonical_u32(&s.2)));
            known_for(word)
        } else {
            Vec::new()
        };
        let Some(m) = k.meta.get_mut(&id) else { continue };
        let mut list = bounded(merge_lists(&id, &m.list, std::slice::from_ref(&me)));
        if let Some(a) = next_adopter(&id, &list, &known) {
            list = bounded(merge_lists(&id, &list, &[a]));
        }
        m.list.clone_from(&list);
        let ask = ask_hold(&id, &list);
        out.extend(list.iter().filter(|a| **a != me).map(|a| (a.clone(), ask.clone())));
    }
    // this round's pulls replace the last round's (a pull no holder answered is dropped: its node asks again only if listed again)
    k.pulling = std::mem::take(&mut k.pulls);
    let pulls: Vec<([u8; 32], Vec<String>)> = k.pulling.iter().map(|(i, l)| (*i, l.clone())).collect();
    for (id, list) in pulls {
        let ask = ask_pull(&id);
        out.extend(list.iter().filter(|a| **a != me).map(|a| (a.clone(), ask.clone())));
    }
    out
}

/// Prove the held epochs for one note (taken out of the book while it proves, so a fetch never waits on another note).
/// ⭐⭐ A-F120 K1b: a note leaves the book only when SPENT (its tag in a held epoch) or, unproven, when its term ran out (K1d). A
/// failed proof KEEPS the note at its last proven state (`absorb_epochs` changes nothing on an error): it was "dropped" before, so a
/// transient prover failure lost a real note's keeping for ever (pillar 5). RESIDUAL, stated: the held epochs are cleared after the
/// flush (`on_epoch`), so a note whose proof failed stays behind them here; K3's re-enrolment by its other keepers is the repair.
fn flush_one(id: [u8; 32]) {
    let (carrier, eps) = {
        let mut k = lock();
        // an unproven entry whose paid term ran out is dropped (the newest held epoch is past it); a proven note has no term
        let newest = k.epochs.back().map(|e| e.epoch);
        if newest.is_some_and(|n| k.expires.get(&id).is_some_and(|&x| n >= x)) {
            k.keys.remove(&id);
            k.expires.remove(&id);
            return;
        }
        let Some(c) = k.keys.remove(&id) else { return };
        let from = c.next_index / EPOCH as u64;
        // ⭐ SC7: the note's own tag shard's record of each epoch
        let beta = c.slots.first().map_or(0, |s| u64::from(p3_field::PrimeField32::as_canonical_u32(&s.2)));
        let eps: Vec<EpochRec> = k.epochs.iter().filter(|e| e.epoch >= from && reads_word(e, beta)).cloned().collect(); // ⛔ A-F137: its key word's shard
        (c, eps)
    };
    let mut c = carrier;
    if eps.is_empty() {
        lock().keys.insert(id, c);
        return;
    }
    let mut keep = true;
    for chunk in eps.chunks(usdm_agg::epoch_chain::LEAF_EPOCHS) {
        match c.absorb_epochs(chunk) {
            Ok(false) => {}
            Ok(true) => {
                keep = false; // spent: dropped
                break;
            }
            Err(e) => {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a reason only, no note, tag or key
                eprintln!("[keeper] ⛔ a note's epochs did not prove ({e}): kept at its last proven epoch (K1b)");
                break;
            }
        }
    }
    if keep {
        lock().keys.insert(id, c);
    } else {
        lock().meta.remove(&id); // ⭐⭐ K3: a spent note's hand-off material goes with it
    }
}

/// A closed epoch (built off the fold thread by the caller). Every [`KEEPER_FLUSH_EPOCHS`] it is proven for every note.
pub fn on_epoch(ep: EpochRec) {
    let ids: Vec<[u8; 32]> = {
        let mut k = lock();
        if k.keys.is_empty() {
            k.epochs.clear();
            return;
        }
        let Some(ep) = ep.without_leaves() else { return };
        if !remember_closed_epoch(&mut k.epochs, ep) {
            return;
        }
        // ⭐ SC7: counted in EPOCHS (k shard records an epoch); ⭐ U1e-i: an epoch's held records arrive as one batch
        // (`submit_epochs` holds all but the last, then calls this with it), so the batch's last record ends the epoch here
        if epochs_held(&k.epochs) < KEEPER_FLUSH_EPOCHS {
            return;
        }
        k.keys.keys().copied().collect()
    };
    for id in ids {
        flush_one(id);
    }
    // every note is now at the epoch after the newest: the held epochs are proven for all of them
    lock().epochs.clear();
    // ⭐⭐ A-F120 K3: one repair round a flush (chain time, never a wall clock): the runtime takes it (`take_repair_due`)
    REPAIR_DUE.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// ⭐⭐ A-F120 K3 — a repair round is due (set at each flush, taken once by the runtime's maintenance pass).
static REPAIR_DUE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Take the due repair round (true once a flush).
#[must_use]
pub fn take_repair_due() -> bool {
    REPAIR_DUE.swap(false, std::sync::atomic::Ordering::Relaxed)
}

/// A wallet's ask: the note's carrier proven to the newest held epoch, its end and its next record. `None` while the note is
/// being proven, unknown, or nothing is proven yet.
pub fn fetch(id: [u8; 32]) -> Option<(Vec<u8>, Lanes, u64)> {
    flush_one(id);
    let k = lock();
    let c = k.keys.get(&id)?;
    Some((c.carrier.clone()?, c.end, c.next_index))
}

/// ⭐ B4b — THE KEEPER'S BOOK SURVIVES ITS RESTART (the trap "process-local state is not state": a RAM-only book strands every
/// enrolled note again when its node restarts). Written beside every canonical-chain checkpoint (`Node::persist_canon`), atomic
/// (a temp file, then a rename), as `postcard(Vec<(id, carrier)>)`. O1-FOOTPRINT-REVIEWED: at most KEEPER_KEYS_MAX carriers, a
/// constant. cons: one write of up to ~92 MB (256 carrier proofs) a checkpoint while the book is full (NOT MEASURED).
pub fn save(snapshot: &std::path::Path) -> std::io::Result<()> {
    let book: Vec<([u8; 32], CanonCarrier, u64)> = {
        let k = lock();
        k.keys.iter().map(|(i, c)| (*i, c.clone(), k.expires.get(i).copied().unwrap_or(u64::MAX))).collect()
    };
    let path = snapshot.with_extension("keeper");
    {
        // ⭐ B4 layer 7: the watches survive the restart beside the book
        let watches: Vec<([u8; 32], BucketWatch)> = buckets().iter().map(|(i, w)| (*i, w.clone())).collect();
        let bp = buckets_path(snapshot);
        if watches.is_empty() {
            let _ = std::fs::remove_file(&bp);
        } else if let Ok(bytes) = postcard::to_allocvec(&watches) {
            let tmp = snapshot.with_extension("buckets.tmp");
            std::fs::write(&tmp, &bytes)?;
            std::fs::rename(&tmp, &bp)?;
        }
    }
    {
        // ⭐⭐ A-F120 K3: each proven note's hand-off material beside the book, so a restarted keeper can still hand its notes on.
        // LOCAL-STORAGE-REQUIRED: the owner's enrolment proof is the one thing a keeper cannot rebuild (only the owner can prove it, and
        // the owner may be away for good); no block, DA record or wire field carries it. bound: ≤ KEEPER_KEYS_MAX (256) entries of
        // ≤ 217,088 B + k onion addresses ≈ 55.6 MB, a constant — never a term in height, blocks or notes.
        let meta: Vec<([u8; 32], NoteMeta)> = lock().meta.iter().map(|(i, m)| (*i, m.clone())).collect();
        let mp = snapshot.with_extension("keepermeta");
        if meta.is_empty() {
            let _ = std::fs::remove_file(&mp);
        } else {
            let bytes = postcard::to_allocvec(&meta).map_err(|e| std::io::Error::other(e.to_string()))?;
            let tmp = snapshot.with_extension("keepermeta.tmp");
            std::fs::write(&tmp, &bytes)?;
            std::fs::rename(&tmp, &mp)?;
        }
    }
    if book.is_empty() {
        let _ = std::fs::remove_file(&path);
        return Ok(());
    }
    let bytes = postcard::to_allocvec(&book).map_err(|e| std::io::Error::other(e.to_string()))?;
    let tmp = snapshot.with_extension("keeper.tmp");
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, &path)
}

/// ⭐ B4b — read the book back at a node's restore. A book that does not decode is set aside (renamed `.bad`), never silently
/// dropped, and the node runs on with an empty book.
pub fn load(snapshot: &std::path::Path) {
    if let Ok(bytes) = std::fs::read(buckets_path(snapshot)) {
        match postcard::from_bytes::<Vec<([u8; 32], BucketWatch)>>(&bytes) {
            Ok(ws) => {
                let mut b = buckets();
                for (i, w) in ws {
                    b.insert(i, w);
                }
            }
            Err(e) => eprintln!("[keeper] ⛔ the watches did not decode ({e}): starting with none"),
        }
    }
    // ⭐⭐ A-F120 K3: the proven notes' hand-off material (a book saved before K3 has none: those notes are handed on once their
    // owner enrols again with a proof). O1-INFINITY-REVIEWED: no chain authority is read back — the material is the OWNER's proof
    // a keeper re-verifies at every hand-off (`adopt`), and its size is ≤ KEEPER_KEYS_MAX (256) entries of ≤ 217,088 B, fixed
    // constants, never the chain's height, notes or spends.
    if let Ok(bytes) = std::fs::read(snapshot.with_extension("keepermeta")) {
        match postcard::from_bytes::<Vec<([u8; 32], NoteMeta)>>(&bytes) {
            Ok(ms) => {
                let mut k = lock();
                for (i, m) in ms {
                    k.meta.insert(i, m);
                }
            }
            Err(e) => eprintln!("[keeper] ⛔ the hand-off material did not decode ({e}): its notes are kept, not handed on"),
        }
    }
    let path = snapshot.with_extension("keeper");
    let Ok(bytes) = std::fs::read(&path) else { return };
    match postcard::from_bytes::<Vec<([u8; 32], CanonCarrier, u64)>>(&bytes) {
        Ok(book) => {
            let n = book.len();
            let mut k = lock();
            for (i, c, x) in book {
                k.keys.insert(i, c);
                // ⭐⭐ A-F120 K1: a proven note is saved with `u64::MAX` (no term) and stays out of the term book; a book saved before K1
                // reloads its terms as they were (an older book's notes were all unproven)
                if x != u64::MAX {
                    k.expires.insert(i, x);
                }
            }
            // DIGITAL-CASH-PRIVACY-REVIEWED: a count only.
            eprintln!("[keeper] resumed {n} kept note(s)");
        }
        Err(e) => {
            let _ = std::fs::rename(&path, path.with_extension("keeper.bad"));
            eprintln!("[keeper] ⛔ the kept book did not decode ({e}): set aside, starting empty");
        }
    }
}

/// ⭐ B4b — hold a closed epoch without proving (the restore's refill from the node's own window): the next close proves it with
/// the rest.
pub fn hold_epoch(ep: EpochRec) {
    let mut k = lock();
    let Some(ep) = ep.without_leaves() else { return };
    if !remember_closed_epoch(&mut k.epochs, ep) {
        return;
    }
    while epochs_held(&k.epochs) > KEEPER_FLUSH_EPOCHS {
        let e0 = k.epochs.front().map(|e| e.epoch);
        while k.epochs.front().map(|e| e.epoch) == e0 && e0.is_some() {
            k.epochs.pop_front();
        }
    }
}

/// Build the closed epoch `e` from the records the node's window holds (its start the end before it) and hand it to the
/// keeper on its own thread. Nothing is built when no note is kept.
/// ⭐ SC7 — a closed epoch's records, one a shard (shard j at j, built by `Node::keeper_epochs_at`), the combined start before it:
/// the watches first (they read the records), then the book, on the keeper's own thread.
pub fn submit_epochs(start: Lanes, eps: Vec<EpochRec>) {
    if !active() || eps.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        bucket_on_epochs(&eps, &start);
        // ⭐ U1e-i: the epoch's held records held first, then the last one closes the batch (and may flush)
        let mut eps = eps;
        let last = eps.pop();
        for ep in eps {
            hold_epoch(ep);
        }
        if let Some(ep) = last {
            on_epoch(ep);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeCharacteristicRing;
    use usdm_decider::hiding_decider::Fa4;

    fn lanes(seed: u64) -> Lanes {
        core::array::from_fn(|i| Fa4::from_u64(seed * 8 + i as u64 + 1))
    }

    #[test]
    fn a_repeated_close_cannot_duplicate_the_keepers_epoch_leaf() {
        let one = |epoch, tags_shard| EpochRec {
            epoch, tags: vec![], records: vec![], c_pre: lanes(10), w: Some(lanes(20)),
            light: None, shards: vec![], tags_shard, records_shard: tags_shard, more: vec![], view: None,
        };
        let mut held = VecDeque::new();
        for i in [2, 3] {
            for shard in [0, 1] {
                assert!(remember_closed_epoch(&mut held, one(i, shard)));
                assert!(!remember_closed_epoch(&mut held, one(i, shard)));
            }
        }
        assert!(!remember_closed_epoch(&mut held, one(2, 1)));
        assert_eq!(held.len(), 4);
        for shard in [0, 1] {
            let rows: Vec<_> = held.iter().filter(|e| e.tags_shard == shard).cloned().collect();
            assert_eq!(rows.len(), 2);
            assert!(usdm_agg::epoch_chain::consecutive(&rows));
        }
        let mut other = one(3, 0);
        other.c_pre = lanes(30);
        assert!(!remember_closed_epoch(&mut held, other));
        assert_eq!(held.len(), 2);
        assert!(held.iter().all(|e| e.epoch == 2));
    }

    /// ⛔ A-F137 PIN — A NOTE ENROLS BY ITS KEY WORD: a 24-bit key word past 2^13 passes the width check (the refusal is then the
    /// stamp's, not "past its width"), a word past 2^24 is refused; the keeper's shard of a word is the epoch leaf's own
    /// (`epoch_chain::shard_of_bucket`) at every width, `reads_word` takes exactly that shard's record, and a scope holds a word
    /// only when one of its runs covers that shard.
    /// TWO-PARTY-REVIEWED: the two sides are the wallet (`canon_carrier::keeper_set_holding` reads a node's `/keeper/scope` and calls
    /// `keeper::scope_holds`) and the keeper node (`keeper::custodies_word` over its own scope, `reads_word` at its flush): the pin
    /// holds both to the one shard rule the epoch leaf proves, so the wallet's choice and the keeper's acceptance cannot disagree.
    #[test]
    fn af137_a_note_enrols_and_is_read_by_its_key_word() {
        let (nf, start) = (lanes(7), lanes(8));
        let word = (1u64 << 23) + 12_345;
        assert_eq!(enrol(nf, word, start, 0, None, None, TERM_DEFAULT, 0), Err("the enrolment's work stamp does not pay for it"), "⛔ a 24-bit key word was refused before its stamp");
        assert_eq!(enrol(nf, 1 << 24, start, 0, None, None, TERM_DEFAULT, 0), Err("the key word is past its width"), "⛔ a word past 24 bits was taken");
        for k in [2u64, 8, 1 << 13, 1 << 16] {
            let s = word_shard(word, k);
            assert_eq!(s, usdm_agg::epoch_chain::shard_of_bucket(word, k as usize), "⛔ k = {k}: the keeper's shard is not the leaf's");
            let rec = |t: u64| EpochRec { epoch: 1, tags: Vec::new(), records: Vec::new(), c_pre: lanes(1), w: None, light: None, shards: Vec::new(), tags_shard: t, records_shard: t, more: Vec::new(), view: Some(usdm_agg::span_chain::ShardView { k, comb_i: lanes(2), comb_w: lanes(3), comb_c: lanes(4), sides: Vec::new() }) };
            assert!(reads_word(&rec(s), word) && !reads_word(&rec((s + 1) % k), word), "⛔ k = {k}: a note read another shard's record");
            assert!(scope_holds(k, &[(s, 1)], word) && !scope_holds(k, &[((s + 1) % k, 1)], word), "⛔ k = {k}: a scope held a shard it does not run over");
        }
    }

    /// ⭐⭐ U1e-i (d) PIN — A WATCH AT k > 1 KEEPS ITS NOTE'S MAKING EPOCH ACROSS TWO SHARDS: the note is made on shard m = 2 (the
    /// paying part) while its bucket's tags are on shard t = 1; the keeper holds both, takes each held shard's record with its own
    /// view, and the watch's light epoch carries the creation walk from shard m and a view naming BOTH shards (so the owner's leaf
    /// walks its W into the combined W); a watch naming the wrong creation shard keeps nothing (dropped at its epoch).
    /// TWO-PARTY-REVIEWED: the payer enrols the watch (`enrol_bucket` with its own part's shard) and the keeper node keeps it from its
    /// own held records (`bucket_on_epochs`); the owner's side reads the kept light epoch (`list_from_watch`, the wallet).
    #[test]
    fn u1ei_a_watch_keeps_a_making_epoch_across_two_shards() {
        use usdm_agg::span_chain::{ShardView, SpanRecord};
        let k = 4u64;
        set_custody(k, vec![0, 1, 2, 3]);
        let leaf = lanes(77_000);
        let (t, m) = (1u64, 2u64);
        // the bucket whose range is shard t at k = 4 (top two bits of the bucket = t)
        // the first bucket whose watch reads shard t alone, by the bucket watch's own rule (`scope_holds_bucket`)
        let beta = (0..1u64 << usdm_decider::whir_rec_block::BUCKET_BITS).find(|&b| scope_holds_bucket(k, &[(t, 1)], b)).expect("a bucket of shard t");
        let e = 9u64;
        let ep = EPOCH as u64;
        let rec = |s: u64| -> EpochRec {
            let recs: Vec<SpanRecord> = (0..ep)
                .map(|j| {
                    let i = e * ep + j;
                    let mut leaves = vec![lanes(10_000 * (s + 1) + i)];
                    if s == m && j == 5 {
                        leaves.push(leaf);
                    }
                    SpanRecord { index: i, tags: vec![lanes(20_000 * (s + 1) + i)], leaves }
                })
                .collect();
            let mut r = usdm_agg::epoch_chain::epoch_rec(&lanes(3), &recs).expect("an epoch");
            r.tags_shard = s;
            r.records_shard = s;
            r
        };
        let full: Vec<EpochRec> = (0..k).map(rec).collect();
        let closes: Vec<(Lanes, Lanes, Lanes)> = full.iter().map(|r| (r.tag_root().expect("tags"), r.w_root().expect("W"), r.c_pre)).collect();
        let eps: Vec<EpochRec> = full.iter().map(|r| EpochRec { view: ShardView::of(&closes, &[r.tags_shard]), ..r.clone() }).collect();
        let id = bucket_id(beta, &leaf, e * ep + 5, 1);
        let nonce = solve_bucket_stamp(&id, TERM_DEFAULT);
        enrol_bucket(beta, leaf, e * ep + 5, 1, m, Some(e - 1), TERM_DEFAULT, nonce).expect("the watch enrols with both shards held");
        let bad = bucket_id(beta, &lanes(77_001), e * ep + 5, 1);
        let nb = solve_bucket_stamp(&bad, TERM_DEFAULT);
        enrol_bucket(beta, lanes(77_001), e * ep + 5, 1, t, Some(e - 1), TERM_DEFAULT, nb).expect("a watch naming the wrong creation shard enrols");
        bucket_on_epochs(&eps, &lanes(3));
        let b = buckets();
        let w = b.get(&id).expect("⛔ the watch was dropped at its making epoch");
        let light = w.epochs.first().expect("⛔ the watch kept no light epoch");
        assert!(light.light.as_ref().is_some_and(|l| l.walk.is_some()), "⛔ the creation walk is missing");
        assert_eq!((light.tags_shard, light.records_shard), (t, m), "⛔ the light epoch's shards");
        let v = light.view.as_ref().expect("⛔ the light epoch has no view");
        assert!(v.side(t).is_some() && v.side(m).is_some() && v.holds(), "⛔ the light view does not name both shards");
        assert!(!b.contains_key(&bad), "⛔ a watch naming the wrong creation shard was kept");
    }

    /// ⭐ B4 TAMPER — THE ENROLMENT'S WORK STAMP PAYS ONLY FOR ITSELF: a stamp ground for one note, start and term pays for that
    /// enrolment, and never for another note, another start or a longer term (each needs its own work).
    #[test]
    fn b4_p_a_keeper_stamp_pays_only_for_its_own_enrolment() {
        let (nf, start) = (lanes(3), lanes(4));
        let nonce = solve_stamp(&nf, &start, 512, TERM_DEFAULT);
        assert!(stamp_pays(&nf, &start, 512, TERM_DEFAULT, nonce), "CALIBRATION: the ground stamp pays");
        assert!(!stamp_pays(&lanes(5), &start, 512, TERM_DEFAULT, nonce), "⛔ LIE PASSED: another note's enrolment rode the stamp");
        assert!(!stamp_pays(&nf, &lanes(6), 512, TERM_DEFAULT, nonce), "⛔ LIE PASSED: another start rode the stamp");
        assert!(!stamp_pays(&nf, &start, 512, TERM_MAX, nonce) || stamp_bits_required(TERM_MAX) <= stamp_bits_required(TERM_DEFAULT),
            "⛔ LIE PASSED: a longer term rode a shorter term's work");
        assert!(stamp_bits_required(TERM_MAX) > stamp_bits_required(TERM_DEFAULT), "a longer term costs more work");
        assert!(!stamp_pays(&nf, &start, 512, TERM_MAX + 1, nonce), "⛔ a term past the maximum was bought");
    }

    /// ⭐⭐ A-F120 K1 TAMPER — A PROVEN ENROLMENT TAKES NO SLOT UNLESS ITS PROOF VERIFIES, AND ITS STAMP PAYS ONLY FOR ITSELF: with a
    /// paid stamp, a proof of the wrong size, an all-zero wrapper-sized one and a flipped real-sized form are each refused at the
    /// verify and leave no slot; the v2 stamp pays for its own `(nf, start, next)` only and is not the unproven form's stamp. The
    /// admitted enrolment itself (a real owned note) is the usdm-agg pin `k1_the_keepers_door_admits_a_real_owned_note_and_refuses_a_lying_prover`.
    #[test]
    fn k1_a_proven_enrolment_takes_no_slot_unless_its_proof_verifies() {
        let (nf, start) = (lanes(41), lanes(42));
        let next = 3 * EPOCH as u64;
        let nonce = solve_enrol_stamp(&nf, &start, next);
        assert!(enrol_stamp_pays(&nf, &start, next, nonce), "CALIBRATION: the ground stamp pays");
        assert!(!enrol_stamp_pays(&lanes(43), &start, next, nonce), "⛔ LIE PASSED: another note rode the stamp");
        assert!(!enrol_stamp_pays(&nf, &lanes(44), next, nonce), "⛔ LIE PASSED: another start rode the stamp");
        assert!(!enrol_stamp_pays(&nf, &start, next + EPOCH as u64, nonce), "⛔ LIE PASSED: another next rode the stamp");
        let wire = usdm_agg::absence_u::spend_wire_bytes(crate::canon_chain::SPEND_SHAPE);
        let mut flipped = vec![0u8; wire];
        flipped[..4].copy_from_slice(&64u32.to_le_bytes());
        flipped[4..68].fill(0xA5);
        for (what, p) in [("short", vec![0u8; 100]), ("all zero", vec![0u8; wire]), ("garbage", flipped)] {
            assert_eq!(
                enrol(nf, 7, start, next, Some(2), Some(&p), 0, nonce),
                Err("the enrolment's proof of a real note does not verify"),
                "⛔ LIE PASSED: a {what} proof enrolled"
            );
        }
        assert!(!lock().keys.contains_key(&key_id(&nf)), "⛔ a refused enrolment took a slot");
        assert!(!lock().expires.contains_key(&key_id(&nf)), "⛔ a refused enrolment entered the term book");
    }

    /// ⭐⭐ A-F120 K3 PIN — THE REPAIR RULES KEEP A NOTE AT k KEEPERS: two diverged lists merge to one union in one order whichever
    /// keeper merges; with k + 1 holding, exactly the last-ranked drops and the first k stay (never below k); with fewer than k
    /// holding, everyone stays; the adopter is the first unlisted known node in rendezvous order, the same from every keeper.
    /// NEGATIVE CONTROL: a rule that counted ALL holders (not those ranked before) would drop the first-ranked too.
    #[test]
    fn k3_the_repair_rules_keep_a_note_at_k_keepers() {
        let id = key_id(&lanes(71));
        let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| (*x).to_string()).collect() };
        let (a, b) = (s(&["n1.onion", "n2.onion", "n3.onion"]), s(&["n2.onion", "n4.onion"]));
        let m = merge_lists(&id, &a, &b);
        assert_eq!(m, merge_lists(&id, &b, &a), "⛔ two keepers merged one note's lists into different orders");
        assert_eq!(m.len(), 4, "⛔ the union lost or doubled a keeper: {m:?}");
        // k + 1 = 4 hold: only the last-ranked drops
        let staying: Vec<&String> = m.iter().filter(|x| stays(&id, x, &m)).collect();
        assert_eq!(staying.len(), KEEPERS_A_NOTE, "⛔ {} of 4 holders stay, not k = {KEEPERS_A_NOTE}", staying.len());
        assert!(!stays(&id, &m[3], &m) && stays(&id, &m[0], &m), "⛔ the wrong keeper drops: not the last in rendezvous order");
        // fewer than k hold: no one drops
        let two = m[..2].to_vec();
        assert!(two.iter().all(|x| stays(&id, x, &two)), "⛔ a keeper dropped a note held by fewer than k");
        // NEGATIVE CONTROL: counting every other holder would drop the FIRST too
        let all_others = |me: &str| m.iter().filter(|x| x.as_str() != me).count() < KEEPERS_A_NOTE;
        assert!(!all_others(&m[0]), "NEGATIVE CONTROL: a count of every holder drops the first-ranked keeper as well");
        // the adopter
        let known = s(&["n5.onion", "n1.onion", "n6.onion"]);
        let ad = next_adopter(&id, &m, &known).expect("an unlisted known node");
        assert!(!m.contains(&ad), "⛔ the adopter is already a keeper");
        let mut rev = known.clone();
        rev.reverse();
        assert_eq!(Some(ad), next_adopter(&id, &m, &rev), "⛔ the adopter depends on the order a keeper learned its peers");
        assert_eq!(next_adopter(&id, &m, &s(&["n1.onion"])), None, "⛔ an adopter was named from listed keepers only");
    }

    /// ⭐⭐ A-F120 K3 SURVIVES — A PROVEN NOTE'S HAND-OFF MATERIAL COMES BACK FROM ITS KEEPER'S RESTART: the owner's enrolment proof, its
    /// end and the keeper list are saved beside the book and read back, and `hand_off_of` serves them with the carrier.
    /// LOCAL-STORAGE-REQUIRED: the TEST's temp files stand for the keeper's book and its hand-off file (the format under test);
    /// bound: one note in a temp folder, removed at the end.
    /// TWO-PARTY-REVIEWED: one keeper before and after its own restart (the two sides are the process that saved and the one that
    /// loads); the keeper-to-keeper hand-off is `adopt`'s, pinned by `k3_a_handed_note_…` and owed a two-node run.
    #[test]
    fn k3_a_proven_notes_hand_off_material_survives_its_keepers_restart() {
        let dir = std::env::temp_dir().join(format!("k3-keeper-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let snap = dir.join("snapshot.bin");
        let nf = lanes(91);
        let id = key_id(&nf);
        let list = vec!["a.onion".to_string(), "b.onion".to_string()];
        {
            let mut k = lock();
            let mut c = CanonCarrier::keeper_of(nf, Fa4::from_u64(5), lanes(92), 2 * EPOCH as u64);
            c.carrier = Some(vec![7u8; 64]);
            k.keys.insert(id, c);
            k.meta.insert(id, NoteMeta { enrol_proof: vec![9u8; 128], enrol_end: lanes(93), list: list.clone() });
        }
        save(&snap).expect("the book saves");
        {
            let mut k = lock();
            k.keys.remove(&id);
            k.meta.remove(&id);
        }
        assert!(hand_off_of(&id).is_none(), "CALIBRATION: the note is gone before the restart's load");
        load(&snap);
        let h = hand_off_of(&id).expect("⛔ a proven note's hand-off material did not come back from the restart");
        assert_eq!((h.2, h.3, h.4, h.7), (vec![9u8; 128], lanes(93), vec![7u8; 64], list), "⛔ the hand-off material changed across the restart");
        {
            let mut k = lock();
            k.keys.remove(&id);
            k.meta.remove(&id);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ⭐⭐ A-F120 K3 PROTOCOL PIN (one keeper) — op 0 for a held note answers HOLDING and merges the asker's list; a forged flood of op 0
    /// asks naming this node for made-up notes queues exactly KEEPER_PULLS_MAX pulls, never more; a hand-off page for a note this keeper
    /// did not ask for this round adopts nothing; only the exact ask shapes are asks.
    /// TWO-PARTY-REVIEWED: the keeper is a process singleton, so two keepers cannot share one test process; the two-node exchange (a
    /// keeper stopped, its fellow handing the note on to an adopter that verifies it) is the real-node check stranded-offline with
    /// k−1 keepers stopped (owed).
    #[test]
    fn k3_the_repair_protocol_merges_bounds_pulls_and_refuses_unasked_pages() {
        let me = "self-k3.onion";
        set_own_addr(me);
        let nf = lanes(101);
        let id = key_id(&nf);
        {
            let mut k = lock();
            let mut c = CanonCarrier::keeper_of(nf, Fa4::from_u64(5), lanes(102), 2 * EPOCH as u64);
            c.carrier = Some(vec![1u8; 32]);
            k.keys.insert(id, c);
            k.meta.insert(id, NoteMeta { enrol_proof: vec![2u8; 32], enrol_end: lanes(103), list: vec![me.to_string()] });
            k.pulls.clear();
        }
        let ask = ask_hold(&id, &["fellow-a.onion".to_string()]);
        assert!(is_ask(&ask), "CALIBRATION: op 0 is a keeper ask");
        let page = serve(&ask);
        assert!(page.starts_with(KEEPER_ANSWER_TAG) && page[8] == OP_HOLD && page[41] == 1, "⛔ a held note was not answered holding");
        assert!(lock().meta[&id].list.contains(&"fellow-a.onion".to_string()), "⛔ the asker's list was not merged");
        for s in 0..40u64 {
            let _ = serve(&ask_hold(&key_id(&lanes(5000 + s)), &[me.to_string()]));
        }
        assert_eq!(lock().pulls.len(), KEEPER_PULLS_MAX, "⛔ a forged flood of 40 listed-but-not-held notes queued other than {KEEPER_PULLS_MAX} pulls");
        let stranger = lanes(104);
        let sid = key_id(&stranger);
        let h = HandOff { nf: stranger, bucket: 5, enrol_proof: vec![0; 8], enrol_end: lanes(105), carrier: vec![0; 8], end: lanes(106), next_index: 0, list: Vec::new() };
        on_answer(&answer(OP_PULL, &sid, true, &postcard::to_allocvec(&h).expect("encodes")), Some(1));
        assert!(!lock().keys.contains_key(&sid), "⛔ an unasked hand-off page was adopted");
        assert!(!is_ask(&[BULK_REQ_KIND_KEEPER, OP_PULL]), "⛔ a short pull was taken as an ask");
        assert!(!is_ask(&[BULK_REQ_KIND_KEEPER, 1, 0]), "⛔ an unknown op was taken as an ask");
        {
            let mut k = lock();
            k.keys.remove(&id);
            k.meta.remove(&id);
            k.pulls.clear();
            k.pulling.clear();
        }
    }

    /// ⭐⭐ A-F120 K3 TAMPER — A HANDED NOTE IS ADOPTED ONLY WITH PROOFS THAT VERIFY: an enrolment proof that does not verify, and
    /// (behind it) a carrier that does not, each take no slot.
    #[test]
    fn k3_a_handed_note_with_proofs_that_do_not_verify_takes_no_slot() {
        let nf = lanes(81);
        let wire = usdm_agg::absence_u::spend_wire_bytes(crate::canon_chain::SPEND_SHAPE);
        let r = adopt(nf, 7, &vec![0u8; wire], lanes(82), &[1, 2, 3], lanes(83), 4 * EPOCH as u64, Some(3));
        assert_eq!(r, Err("the handed note's enrolment proof does not verify"), "⛔ LIE PASSED: an unverifiable enrolment was adopted");
        assert!(!lock().keys.contains_key(&key_id(&nf)), "⛔ a refused hand-off took a slot");
    }

    /// ⭐⭐ A-F120 K1 SURVIVES — A PROVEN NOTE COMES BACK FROM ITS KEEPER'S RESTART WITH NO TERM, AND A TERM-HELD ONE WITH ITS TERM: the
    /// book is saved beside the checkpoint and read back; the proven note (never in the term book) stays out of it, the unproven
    /// entry keeps its last paid epoch. NEGATIVE CONTROL: a book saved before K1 (every note with a term) reloads every term.
    /// LOCAL-STORAGE-REQUIRED: the TEST's temp files stand for the keeper's book (`save`/`load`, the format under test) and a pre-K1
    /// book; bound: one book of at most two notes in a temp folder, removed at the end.
    #[test]
    fn k1_a_proven_note_survives_its_keepers_restart_without_a_term() {
        let dir = std::env::temp_dir().join(format!("k1-keeper-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let snap = dir.join("snapshot.bin");
        let (proven, unproven) = (lanes(61), lanes(62));
        let (ip, iu) = (key_id(&proven), key_id(&unproven));
        {
            let mut k = lock();
            k.keys.insert(ip, CanonCarrier::keeper_of(proven, Fa4::from_u64(3), lanes(63), 0));
            k.keys.insert(iu, CanonCarrier::keeper_of(unproven, Fa4::from_u64(3), lanes(63), 0));
            k.expires.insert(iu, 4096);
        }
        save(&snap).expect("the book saves");
        {
            let mut k = lock();
            for i in [ip, iu] {
                k.keys.remove(&i);
                k.expires.remove(&i);
            }
        }
        load(&snap);
        {
            let k = lock();
            assert!(k.keys.contains_key(&ip) && k.keys.contains_key(&iu), "⛔ a kept note did not come back from the restart");
            assert!(!k.expires.contains_key(&ip), "⛔ a PROVEN note came back with a term (money that expires)");
            assert_eq!(k.expires.get(&iu), Some(&4096), "CALIBRATION: an unproven entry keeps its paid term");
        }
        // NEGATIVE CONTROL: a pre-K1 book names a term for every note, and each reloads with it
        let old: Vec<([u8; 32], CanonCarrier, u64)> = vec![(ip, CanonCarrier::keeper_of(proven, Fa4::from_u64(3), lanes(63), 0), 777)];
        std::fs::write(snap.with_extension("keeper"), postcard::to_allocvec(&old).expect("encodes")).expect("writes");
        load(&snap);
        assert_eq!(lock().expires.get(&ip), Some(&777), "NEGATIVE CONTROL: a pre-K1 book's term reloads (the wallet's proven re-enrolment lifts it)");
        {
            let mut k = lock();
            for i in [ip, iu] {
                k.keys.remove(&i);
                k.expires.remove(&i);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
