// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ B5-PAYOUT — THE ZCASH PAYOUT LANE: how a burn owed in ZEC is paid from the vault's shielded Orchard notes, authorized by the
//! vault's FROST key (`frost_zec`) over the mesh, and released once each custodian's own Zcash view shows it ten blocks deep
//! (docs/ZCASH-HOLD-AND-BRIDGE-DEEP-AUDIT-20261128.md "B5-PAYOUT, decided"; the twin of `sol_payout`).
//!
//! THE SHAPE (BORROWED: this chain's Solana and Ether payout lanes; FROST's two-round signing, RFC 9591 §5; ZIP 374's PCZT roles).
//! A Zcash payout is a PCZT the slot's PROPOSER builds and proves with its own Zcash view (zec-light `vault_pczt`): unlike a Solana
//! message, it cannot be rebuilt alike by every custodian (each spend's `alpha`, each note's `rseed` and `rcv` are the builder's
//! randomness). So the proposer SEALS the PCZT to each vault member's ML-KEM key (DB-110: no payout destination or amount rides
//! the open mesh), the round carries only its blake3 digest in clear, and each member that opens its copy READS it (zec-light
//! `vault_inspect`: the outputs it pays, which are change back to the vault, which spends still need a signature, the sighash and
//! each spend's `alpha`) and takes part only when the payout is EXACTLY the leg its own book owes: one output to the redeemer of
//! `release − fee`, every other output change to the vault, the fee within the cap. A member's part carries, per slot, one FROST
//! commitment (then one share) PER SPEND that needs a signature: every real vault spend is signed under its own `alpha`
//! (`frost_zec::sign_share`). With every share in, any member aggregates each spend's signature and finishes the PCZT (zec-light
//! `vault_finish`: each signature verified under its `rk`, the transaction extracted and handed to a custodian's zebrad).
//! A deposit address is a diversified address of the vault's own key (`zec_watch`), so a deposit's note is already the vault's
//! note: there is no sweep step (the Solana lane's one-time accounts have no twin here).
//!
//! THE GUARDS (the other lanes' F1–F7): F1 a burn is paid only from a final block and after its pay-after; F2 the vault key is
//! the one the chain recorded for this row (`PegLedger::vault_coin_key`) and this node's packages are of that key; F4 a lock per
//! burn, and Zcash's own nullifier rule: a vault note is spent once, so a round's PCZT can land at most once; F5 the release is
//! queued only when this node's OWN view shows the payout mined [`crate::zec_watch::CONFIRMATIONS`] deep; F7 the fee is at most a
//! `FEE_SHARE_MAX_DIVISOR`-th of the release and comes out of it, so the vault never pays out more than the burn released.
//! §9.6 (a lane, not a door): nothing enters consensus except the release object (`Class::ReleaseConfirm`). (5) bounded: one leg a
//! round, at most `frost_sol::SLOTS` slots × [`SPENDS_MAX`] spends of commitments and shares, at most `VAULT_MAX` sealed copies.
//! (7) SCALE: a vault's sixteen members and sixty slots, whatever the bonded set. (8) (c) keys, as a threshold: fewer than `min`
//! slots sign nothing, and each member signs only a PCZT its own book and its own view agree with.
//! LONG-TERM: the book holds one row per burn the chain still owes; rounds and nonces are RAM, dropped at settlement or when the
//! round ages past `ROUND_TTL_MS` unsent (its leg unlocks and rides the next round).
//! CLASSICAL-BRIDGE-ENDPOINT: the spend authorization is Zcash's own RedPallas (made by `frost_zec`), the foreign chain's endpoint.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use reddsa_frost::frost::redpallas as frost; // CLASSICAL-CRYPTO-EXEMPT: Zcash's own RedPallas, the Zcash vault's key (bridge endpoint)
use serde::{Deserialize, Serialize};

use crate::node::Node;
use crate::protocol::WireMsg;

/// The most spends one payout may need signed (the vault's notes it consumes; Orchard pads a bundle to at least two actions).
pub const SPENDS_MAX: usize = 16;

/// ⭐ A-F339 v4 ZEC — the most sends of one key one poll's reading of its own sends lists (zec-light `vault_sends`,
/// `ZecPayoutLane::read_names`), the oldest first.
pub const SENDS_MAX: usize = 64;
/// The lane's poll.
pub const POLL_MS: u64 = crate::btc_payout::PAYOUT_POLL_MS;
/// A round not sent within this long is dropped (its leg unlocks); a proven PCZT does not expire on its own before Zcash's
/// default expiry (40 blocks, ~50 min), so the round ends well inside it.
pub const ROUND_TTL_MS: u64 = 20 * 60 * 1000;
/// The most bytes a round carries (sixteen sealed copies of a proven PCZT and every part).
pub const ROUND_MAX: usize = 2 * 1024 * 1024;

/// ⭐ A-F334 — Zcash's ZIP 317 marginal fee, zatoshis a logical action. A note worth no more than the action that spends it is never
/// moved (zec-light's sweep leaves it), so dust anyone sends to a replaced key neither costs the vault a fee nor holds the key alive.
pub const MARGINAL_ZAT: u64 = 5_000;
/// ZIP 317's grace: a transaction pays for at least this many actions.
pub const GRACE_ACTIONS: u64 = 2;
/// ⭐ A-F341 v16 — what a witness pays its own wallet back (`ZecPayoutLane::witness`): only the fee is spent.
pub const WITNESS_ZAT: u64 = 1_000;
/// ⭐ A-F341 v16 — how far past the height a witness was sent at its wallet scans before it is sent again: a transaction expires 40
/// blocks after the height it was built at (zcash_primitives' default), and one mined at its last height is final this deep later.
pub const WITNESS_LAPSE: u64 = 40 + crate::zec_watch::CONFIRMATIONS;

/// ZIP 317's conventional fee of a transaction of `actions` logical actions.
#[must_use]
pub fn zip317_fee(actions: u64) -> u64 {
    MARGINAL_ZAT.saturating_mul(actions.max(GRACE_ACTIONS))
}

/// ⭐ A-F334 — THE HAND-OVER OF REPLACED KEY `old_ak` TO KEY `new_ak`: the leg its rounds name, and the tag of the receiving key's
/// diversified address it pays (zec-light `vault_address`), so every custodian of either key derives the same destination.
#[must_use]
pub fn handover_leg(old_ak: &[u8; 32], new_ak: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("musdm.zec.handover.v1");
    h.update(old_ak);
    h.update(new_ak);
    *h.finalize().as_bytes()
}

/// ⭐ A-F334 — THE MEMO A HAND-OVER CARRIES: ZIP 302's "no particular meaning" form (`0xFF`, as a payout's), then its leg, ⭐ A-F339 v2
/// the giving key and the giving row's archive under the receiving row's view seed (`node_files::row_archive`; zeros when the
/// proposer held no seed to form it), zero-padded to Zcash's 512 bytes, as hex. Encrypted to the receiving key, whose every
/// custodian reads it there to judge the hand-over's fee (`judge_handover_cost`, by its shape: [`is_handover_memo`]) and, after the
/// giving row retires, to learn it back (`ZecPayoutLane::walk_archives`); a payout's memo is a tag under another derivation
/// (`payout_memo`), so the two never meet.
#[must_use]
pub fn handover_memo(old_ak: &[u8; 32], new_ak: &[u8; 32], archive: &[u8; crate::node_files::ROW_ARCHIVE_BYTES]) -> String {
    let mut m = [0u8; 512];
    m[..65].copy_from_slice(&handover_memo_head(old_ak, new_ak));
    m[65..129].copy_from_slice(archive);
    hex(&m)
}

/// ⭐ A-F339 v2 — THE GIVING ROW'S ARCHIVE A HAND-OVER FROM `old` INTO THE CURRENT ROW `cur` CARRIES, as this node forms it: under the
/// current row's view seed when this node holds it (`cur.seed`), else none (zeros). ⭐ R7 (A-F358): a merge's hand-over into another
/// vault carries none, so its memo is one exact function of the two keys ([`merge_memo`]) that the giving key's own view finds.
fn handover_archive(cur: &Dest, old: &Keys) -> [u8; crate::node_files::ROW_ARCHIVE_BYTES] {
    cur.seed.filter(|_| cur.vault == old.vault).map_or([0; crate::node_files::ROW_ARCHIVE_BYTES], |next| crate::node_files::row_archive(&next, &old.ak, &old.seed, old.since_tick))
}

/// ⭐ A-F339 v2 — WHETHER A SIGNER OF THE HAND-OVER FROM `old` INTO `cur` SIGNS AN OUTPUT CARRYING `memo_hex`: holding the current
/// row's view seed, or handing over into another vault (R7, A-F358: [`merge_memo`]), only the exact memo with the archive it forms
/// itself; else (a member of the giving row only, ⭐ A-F336's case) any memo of the pair's hand-over shape, the giving row's word.
fn signs_handover_memo(memo_hex: &str, cur: &Dest, old: &Keys) -> bool {
    match (cur.seed, cur.vault == old.vault) {
        (None, true) => is_handover_memo(memo_hex, &old.ak, &cur.ak),
        _ => memo_hex.eq_ignore_ascii_case(&handover_memo(&old.ak, &cur.ak, &handover_archive(cur, old))),
    }
}

/// ⭐ R7, COINS FIRST (A-F358) — THE MEMO OF A MERGE'S HAND-OVER from the giving key `old_ak` into the receiving vault's key `new_ak`:
/// the pair's head and no archive. One exact value, so the giving key's own view lists every such send (zec-light `vault_tagged`).
#[must_use]
pub fn merge_memo(old_ak: &[u8; 32], new_ak: &[u8; 32]) -> String {
    handover_memo(old_ak, new_ak, &[0; crate::node_files::ROW_ARCHIVE_BYTES])
}

/// ⭐ A-F339 v2 — how far one searched key's hand-over memos were read (`ZecPayoutLane::walk_archives`): every note mined at or below
/// `read_to` was read once; `pending`, by txid, the archives read whose transaction the chain has not booked yet, as (giving key, view
/// seed, start tick).
/// ⭐ A-F339 v3: `scanned_whole` once a step read the memos of a view scanned through its tip; with nothing pending the key's
/// hand-overs are read whole (the keys that handed over into it kept).
#[derive(Debug, Default, Clone)]
pub struct KeyWalk {
    read_to: u64,
    pending: BTreeMap<[u8; 32], ([u8; 32], [u8; 32], u64)>,
    /// ⭐ A-F339 v4 ZEC: the pending archives read from this key's own change (`named_in`): its own word, kept without a booking
    own: BTreeSet<[u8; 32]>,
    scanned_whole: bool,
}

impl KeyWalk {
    /// ⭐ A-F339 v3 — this key's hand-overs read whole: a step over a view scanned through its tip, and every archive it named kept.
    fn whole(&self) -> bool {
        self.scanned_whole && self.pending.is_empty()
    }
}

/// ⭐ A-F339 v4 ZEC — what this node's own view of one row of its vault read of the A-F339 naming (`ZecPayoutLane::read_names`), ten
/// deep: whether it paid out or carries a name, and the rows it names where a walk can learn them again.
#[derive(Debug, Default, Clone)]
pub struct NameRead {
    /// its ff-tagged notes (hand-overs into it, its own change's namings) read through this height
    read_to: u64,
    /// its own sends read through this height (no longer read once it `paid`), and ⭐ (Codex's review of 70804d90d) at that height
    /// through this send (zec-light's opaque cursor, `vault_sends`), `None` when all of that height was read ([`sends_cursor`])
    sends_to: u64,
    sends_after: Option<String>,
    /// its view and both readings reached its tip at the last poll
    whole: bool,
    /// it sent something that is no hand-over of its own (a payout), or a hand-over into it carries an archive that opens under its
    /// view seed (a walk reaches that giver only through it)
    paid: bool,
    /// the rows its history names (start tick, key, view seed): its own change's namings (its own word), and hand-overs into it
    /// carrying an archive that opens under its view seed whose transaction the chain booked as the vault's hand-over
    names: BTreeSet<(u64, [u8; 32], [u8; 32])>,
    /// such hand-overs the chain has not booked yet, by txid
    unbooked: BTreeMap<[u8; 32], (u64, [u8; 32], [u8; 32])>,
}

/// ⭐ A-F339 v3 — the least time between two laps of the search for a released leg's payment (`ZecPayoutLane::slide_trail`): a new lap
/// makes a view again for each key it learns, scanning from that key's start, so it waits for the source to have something new.
/// CACHE-ONLY: paces this node's own search.
pub const SEARCH_LAP_MS: u64 = 10 * 60 * 1000;

/// ⭐ A-F339 v2 — the giving key, view seed and start tick a hand-over memo `memo` (its 512 bytes) received by the key `ak` (view seed
/// `seed`) names: the hand-over shape from the giving key it carries to `ak` ([`is_handover_memo`]) and an archive that opens under
/// `seed` for that giver. `None` for anything else.
#[must_use]
pub fn archived_in(memo: &[u8], ak: &[u8; 32], seed: &[u8; 32]) -> Option<([u8; 32], [u8; 32], u64)> {
    let giver: [u8; 32] = memo.get(33..65)?.try_into().ok()?;
    if !is_handover_memo(&hex(memo), &giver, ak) || giver == *ak {
        return None;
    }
    let (s, since) = crate::node_files::open_row_archive(seed, &giver, memo.get(65..129)?)?;
    Some((giver, s, since))
}

/// ⭐ A-F339 v2 — the first 65 bytes of every hand-over memo from `old_ak` to `new_ak`: `0xFF`, the pair's leg, the giving key.
#[must_use]
pub fn handover_memo_head(old_ak: &[u8; 32], new_ak: &[u8; 32]) -> [u8; 65] {
    let mut m = [0u8; 65];
    m[0] = 0xFF;
    m[1..33].copy_from_slice(&handover_leg(old_ak, new_ak));
    m[33..].copy_from_slice(old_ak);
    m
}

/// ⭐ A-F339 v2 — WHETHER `memo_hex` IS A HAND-OVER MEMO FROM `old_ak` TO `new_ak`: its 512 bytes begin with the pair's head
/// ([`handover_memo_head`]) and are zero after the archive, whatever the archive holds (only a holder of the receiving row's view
/// seed can open it, and a judge of the move needs none).
#[must_use]
pub fn is_handover_memo(memo_hex: &str, old_ak: &[u8; 32], new_ak: &[u8; 32]) -> bool {
    unhex(memo_hex).is_some_and(|m| m.len() == 512 && m[..65] == handover_memo_head(old_ak, new_ak) && m[129..].iter().all(|b| *b == 0))
}

/// ⭐ A-F339 v4 ZEC — THE NAMING LEG of replaced key `named_ak` in a payout of key `by_ak`: derived apart from a hand-over's
/// ([`handover_leg`]), so a naming memo never has a hand-over's shape ([`is_handover_memo`]) and no hand-over's fee is booked for it.
#[must_use]
pub fn naming_leg(named_ak: &[u8; 32], by_ak: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("musdm.zec.naming.v1");
    h.update(named_ak);
    h.update(by_ak);
    *h.finalize().as_bytes()
}

/// ⭐ A-F339 v4 ZEC — the first 65 bytes of every naming memo of `named_ak` by `by_ak`: `0xFF`, the pair's naming leg, the named key.
#[must_use]
pub fn naming_memo_head(named_ak: &[u8; 32], by_ak: &[u8; 32]) -> [u8; 65] {
    let mut m = [0u8; 65];
    m[0] = 0xFF;
    m[1..33].copy_from_slice(&naming_leg(named_ak, by_ak));
    m[33..].copy_from_slice(named_ak);
    m
}

/// ⭐ A-F339 v4 ZEC (the SOL lane's notice, `sol_payout::archived_notice`, for Zcash) — THE MEMO A PAYOUT'S CHANGE CARRIES TO NAME A
/// REPLACED KEY: the pair's naming head ([`naming_memo_head`]), then the named row's archive under the paying row's view seed
/// (`node_files::row_archive`), zero-padded to Zcash's 512 bytes, as hex. It rides the change back to the paying key (no extra action,
/// no extra fee), where every holder of that key's view seed reads it, and a walk learns the named row from it
/// (`ZecPayoutLane::walk_archives`). Only change of the paying key's own spend counts: anyone holding its view seed can send it a note
/// with any memo, but only its signing quorum spends its notes, and that quorum's judges checked the memo (`judge_reading`).
#[must_use]
pub fn naming_memo(named_ak: &[u8; 32], by_ak: &[u8; 32], archive: &[u8; crate::node_files::ROW_ARCHIVE_BYTES]) -> String {
    let mut m = [0u8; 512];
    m[..65].copy_from_slice(&naming_memo_head(named_ak, by_ak));
    m[65..129].copy_from_slice(archive);
    hex(&m)
}

/// ⭐ A-F339 v4 ZEC — whether `memo_hex` is a naming memo of `named_ak` by `by_ak`: its 512 bytes begin with the pair's naming head
/// and are zero after the archive, whatever the archive holds.
#[must_use]
pub fn is_naming_memo(memo_hex: &str, named_ak: &[u8; 32], by_ak: &[u8; 32]) -> bool {
    unhex(memo_hex).is_some_and(|m| m.len() == 512 && m[..65] == naming_memo_head(named_ak, by_ak) && m[129..].iter().all(|b| *b == 0))
}

/// ⭐ A-F339 v4 ZEC — the key, view seed and start tick a naming memo `memo` (its 512 bytes) on the change of key `by_ak` (view seed
/// `seed`) names: the naming shape for that key and an archive that opens under `seed` for it. `None` for anything else.
#[must_use]
pub fn named_in(memo: &[u8], by_ak: &[u8; 32], seed: &[u8; 32]) -> Option<([u8; 32], [u8; 32], u64)> {
    let named: [u8; 32] = memo.get(33..65)?.try_into().ok()?;
    if !is_naming_memo(&hex(memo), &named, by_ak) || named == *by_ak {
        return None;
    }
    let (s, since) = crate::node_files::open_row_archive(seed, &named, memo.get(65..129)?)?;
    Some((named, s, since))
}

/// ⭐ A-F339 v4 ZEC (the SOL lane's `judged_naming`) — WHETHER A JUDGE OF A PAYOUT OF ROW `k` SIGNS ITS CHANGE CARRYING `memo_hex`: a
/// naming of a row the chain records as replaced, other than the paying row, carrying the archive this judge forms itself from both
/// rows' view seeds. A judge without the named row's seed signs no naming of it: every naming the paying row's quorum signs is then
/// that quorum vouching the named row's seed, each signer holding it from the row's generation or a carry its own quorum vouched
/// (`frost_lane::vouch`), so a custodian without that row's view and a walker from the paying row may take the seed it carries.
/// A proposer names only a row it holds the view of (`ZecPayoutLane::naming_due`); while most of the paying row lacks the named
/// row's seed, that proposer's rounds wait and the others' carry no naming.
/// CACHE-ONLY: decides only what this custodian signs.
fn judged_naming(node: &Node, k: &Keys, memo_hex: &str) -> bool {
    node.peg().vault_keys(k.vault).iter().filter(|r| r.replaced_tick.is_some() && r.since_tick != k.since_tick).any(|r| {
        let Some(named) = node.peg().vault_coin_key(k.vault, r.since_tick, k.coin) else { return false };
        crate::frost_lane::view_seed(k.vault, r.since_tick, k.coin)
            .is_some_and(|seed| memo_hex.eq_ignore_ascii_case(&naming_memo(&named, &k.ak, &crate::node_files::row_archive(&k.seed, &named, &seed, r.since_tick))))
    })
}

/// ⭐ A-F339 v4 ZEC — whether a change output's memo `memo_hex` carries nothing: absent, or Zcash's "no memo" (`0xF6`, then zeros),
/// or all zeros.
fn memo_empty(memo_hex: Option<&str>) -> bool {
    memo_hex.is_none_or(|m| m.is_empty() || unhex(m).is_some_and(|b| b.iter().skip(1).all(|x| *x == 0) && matches!(b.first(), None | Some(0 | 0xF6))))
}

/// ⭐ A-F339 v4 ZEC (Codex's review of 70804d90d) — WHERE A READING OF A VIEW'S OWN SENDS GOES ON FROM, having been at `at`: the
/// view's next cursor (`read_to`, and `next`, the send at that height it stopped after: zec-light's `vault_sends`, by height then
/// txid) while it lies at or below `deep`, the depth the reading counts; a cursor past `deep` listed every send through `deep`, so
/// the end of that height. Never back before `at`: a view reset below the cursor is read on from where it was. So each send is
/// counted once, and a height split across pages, or holding more sends than a page, is read on.
/// CACHE-ONLY: a position in this node's own reading of its own view.
fn sends_cursor(at: (u64, Option<String>), read_to: u64, next: Option<String>, deep: u64) -> (u64, Option<String>) {
    if read_to < at.0 {
        at
    } else if read_to <= deep {
        (read_to, next)
    } else if deep >= at.0 {
        (deep, None)
    } else {
        at
    }
}

/// One burn's ZEC obligation as THIS custodian opened it (zatoshis).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZecObligation {
    pub release_zat: u64,
    pub redeem_to: String,
    pub burn_height: u64,
    pub pay_after: u64,
}

/// The custodian's ZEC book.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ZecBook {
    pub obligations: BTreeMap<[u8; 32], ZecObligation>,
    pub locks: BTreeMap<[u8; 32], [u8; 32]>,
}

/// One member's part of a round: per slot, its entries per spend action `(action index, commitment or share bytes)`, signed by
/// its validator key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    pub member: [u8; 32],
    pub entries: Vec<(u16, Vec<(u32, Vec<u8>)>)>,
    pub pubkey: Vec<u8>,
    pub sig: Vec<u8>,
}

/// A signing round as it rides the mesh: the leg, the fee, the PCZT's digest, the PCZT sealed to each member, and the parts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Round {
    pub vault: u32,
    pub since_tick: u64,
    pub coin: u32,
    pub leg: [u8; 32],
    pub fee: u64,
    pub pczt_digest: [u8; 32],
    pub sealed: Vec<([u8; 32], Vec<u8>)>,
    pub commits: Vec<Part>,
    pub shares: Vec<Part>,
}

impl Round {
    /// The round's name: everything its signers sign over (the sealed copies and the parts excluded).
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        let core = (self.vault, self.since_tick, self.coin, self.leg, self.fee, self.pczt_digest);
        *blake3::Hasher::new_derive_key("musdm.zec.payout.round.v1").update(&postcard::to_stdvec(&core).unwrap_or_default()).finalize().as_bytes()
    }

    fn part_statement(id: &[u8; 32], kind: u8, p: &Part) -> Vec<u8> {
        let mut m = crate::pqauth::node_statement(b"musdm.zec.payout.part.v1");
        m.extend_from_slice(id);
        m.push(kind);
        m.extend_from_slice(&p.member);
        m.extend_from_slice(blake3::hash(&postcard::to_stdvec(&p.entries).unwrap_or_default()).as_bytes());
        m
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Round> {
        if bytes.len() > ROUND_MAX {
            return None;
        }
        let r: Round = crate::chain_object::decode_exact(bytes)?;
        let parts_ok = |ps: &[Part]| {
            ps.len() <= crate::custody_vaults::VAULT_MAX
                && ps.iter().all(|p| p.entries.len() <= usize::from(crate::frost_sol::SLOTS) && p.entries.iter().all(|(_, a)| a.len() <= SPENDS_MAX))
        };
        (r.sealed.len() <= crate::custody_vaults::VAULT_MAX && parts_ok(&r.commits) && parts_ok(&r.shares)).then_some(r)
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).unwrap_or_default()
    }
}

/// What a member reads from a round's PCZT through its own view: the sighash and, per spend that needs a signature, its alpha.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    pub pczt_hex: String,
    pub sighash: [u8; 32],
    pub spends: BTreeMap<u32, [u8; 32]>,
    /// ⭐ A-F319: the payout's txid and expiry height (0 = none), as the view computed them from this PCZT's effects (ZIP 244: no
    /// signature or proof is in a txid), so this member follows the mined payout by its own view whoever sends it; `None` from a
    /// view that does not compute it (an older zec-light: the member then follows only a payout it sent)
    pub paid_by: Option<(String, u64)>,
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    unhex(s)?.try_into().ok()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// ⭐ THE PAYOUT A PCZT MEANS, JUDGED ON THIS CUSTODIAN'S OWN BOOK: its view's reading of the PCZT (`vault_inspect`) must pay the
/// leg's redeemer exactly `release − fee` in ONE output, every other output must be change back to the vault (or a zero-value pad),
/// and the fee must be within the cap; then the sighash and each spend's alpha. `None` otherwise.
#[must_use]
/// ⭐ A-F319 v13 — THE MEMO A ZCASH PAYOUT CARRIES FOR ITS LEG `nf`: ZIP 302's "no particular meaning" form (`0xFF`, then the leg's
/// tag, `node_files::payout_tag` under the row's view seed), zero-padded to Zcash's 512 bytes, as hex. Encrypted to the redeemer;
/// the vault's outgoing key recovers it, so every custodian checks it before signing (`judge_reading`) and finds the payout by it
/// afterwards in its own view (zec-light `vault_tagged`), absent or not. Nobody else can link the burn to the payout.
#[must_use]
pub fn payout_memo(view_seed: &[u8; 32], nf: &[u8; 32]) -> String {
    let mut m = [0u8; 512];
    m[0] = 0xFF;
    // CACHE-ONLY: a tag derived from this node's own view seed and the leg; it moves no chain state
    m[1..33].copy_from_slice(&crate::node_files::payout_tag(view_seed, nf));
    hex(&m)
}

/// ⭐ A-F339 v4 ZEC: an output back to the vault (its change, or a zero-value output) carries no memo, or one `naming_ok` takes (the
/// naming memo this judge forms itself: `ZecPayoutLane::judge`), so no change carries a naming its judges did not check.
pub fn judge_reading(ob: &ZecObligation, fee: u64, view: &serde_json::Value, pczt_hex: &str, memo: &str, naming_ok: impl Fn(&str) -> bool) -> Option<Reading> {
    if fee.saturating_mul(crate::btc_payout::FEE_SHARE_MAX_DIVISOR) > ob.release_zat {
        return None;
    }
    let pay = ob.release_zat.checked_sub(fee).filter(|p| *p > 0)?;
    // ⭐ A-F250 (lane eco, 2026-12-07): the fee the PCZT ACTUALLY leaves to the miner (zec-light's `vault_inspect`: Σ verified spends −
    // Σ verified outputs over both Orchard-family pools, a PCZT with any transparent or Sapling part refused) never exceeds the fee
    // this round names. With every output listed and verified, the payout exactly `pay` and the fee bounded, the vault's own change
    // is all the rest: no part of the spends can leave unseen. A view without the figure (an older zec-light) is refused.
    if view["fee_zat"].as_u64()? > fee {
        return None;
    }
    let mut to_redeemer = 0usize;
    let mut spends = BTreeMap::new();
    for a in view["actions"].as_array()? {
        let zat = a["zat"].as_u64().unwrap_or(0);
        let own = a["own"].as_bool().unwrap_or(false);
        let to = a["to"].as_str().unwrap_or("");
        if own && !memo_empty(a["memo_hex"].as_str()) && !a["memo_hex"].as_str().is_some_and(&naming_ok) {
            return None; // ⭐ A-F339 v4 ZEC: change carrying a memo that is no naming this judge forms
        }
        if !own && zat > 0 {
            if to != ob.redeem_to.trim() || zat != pay {
                return None; // an output that is neither the owed payout nor the vault's own change
            }
            // ⭐ A-F319 v13: the payout carries exactly its leg's tag, so every custodian can find it later by that tag alone
            if !a["memo_hex"].as_str().is_some_and(|m| m.eq_ignore_ascii_case(memo)) {
                return None;
            }
            to_redeemer += 1;
        }
        if a["needs_sig"].as_bool().unwrap_or(false) {
            let i = u32::try_from(a["index"].as_u64()?).ok()?;
            spends.insert(i, unhex32(a["alpha_hex"].as_str()?)?);
        }
    }
    (to_redeemer == 1 && !spends.is_empty() && spends.len() <= SPENDS_MAX)
        .then(|| {
            let paid_by = view["txid"].as_str().filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())).map(|t| (t.to_ascii_lowercase(), view["expiry_height"].as_u64().unwrap_or(0)));
            Some(Reading { pczt_hex: pczt_hex.to_string(), sighash: unhex32(view["sighash_hex"].as_str()?)?, spends, paid_by })
        })
        .flatten()
}

/// ⭐ A-F334 — THE HAND-OVER A PCZT MEANS, judged on this custodian's own view of the GIVING key (`view`, zec-light's
/// `vault_inspect` of that key): the fee it leaves the miner is exactly the round's and never above ZIP 317's for the logical
/// actions a whole-note move carries (one a spend, one more when the output lands in the other Orchard-family pool, whatever
/// padding the bundle adds); every output that carries value goes to `to` (the receiving key's hand-over address, derived by this
/// custodian's own view of that key) with a memo `memo_ok` takes (⭐ A-F339 v2: the exact memo when this custodian forms the archive
/// itself, else any of the pair's hand-over shape), and there is exactly one; none returns to the giving key
/// (no change: the spends' whole value less the fee reaches the receiving key, since zec-light's fee is every verified spend less
/// every verified output); and at least one, at most `SPENDS_MAX`, spends need signing. Then the sighash and each spend's alpha.
/// `None` otherwise. What the round moves is fixed by the chain's two key records and the fee rule: a proposer can choose only
/// which of the giving key's notes go, never where they go, and can overpay by at most one marginal fee.
#[must_use]
pub fn judge_handover(fee: u64, view: &serde_json::Value, pczt_hex: &str, to: &str, memo_ok: impl Fn(&str) -> bool) -> Option<Reading> {
    let actions = view["actions"].as_array()?;
    if view["fee_zat"].as_u64()? != fee {
        return None;
    }
    let mut delivered = 0usize;
    let mut spends = BTreeMap::new();
    for a in actions {
        if a["zat"].as_u64().unwrap_or(0) > 0 {
            let own = a["own"].as_bool().unwrap_or(false);
            if own || a["to"].as_str().unwrap_or("") != to.trim() || !a["memo_hex"].as_str().is_some_and(&memo_ok) {
                return None; // change back to the giving key, another destination, or another memo
            }
            delivered += 1;
        }
        if a["needs_sig"].as_bool().unwrap_or(false) {
            let i = u32::try_from(a["index"].as_u64()?).ok()?;
            spends.insert(i, unhex32(a["alpha_hex"].as_str()?)?);
        }
    }
    if delivered != 1 || spends.is_empty() || spends.len() > SPENDS_MAX || fee > zip317_fee(u64::try_from(spends.len()).ok()?.saturating_add(1)) {
        return None;
    }
    let paid_by = view["txid"].as_str().filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())).map(|t| (t.to_ascii_lowercase(), view["expiry_height"].as_u64().unwrap_or(0)));
    Some(Reading { pczt_hex: pczt_hex.to_string(), sighash: unhex32(view["sighash_hex"].as_str()?)?, spends, paid_by })
}

/// ⭐ A-F334 — A HAND-OVER'S FEE, the evidence a custodian of the vault judges before it signs the `Class::ReserveCost` that books it
/// (`ZecPayoutLane::judge_cost`): which key gave, which received (its row and key), the Zcash transaction and the fee it paid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverCost {
    pub vault: u32,
    pub old_ak: [u8; 32],
    pub new_since: u64,
    pub new_ak: [u8; 32],
    /// the Zcash txid as zec-light writes it (hex of its display bytes)
    pub txid: [u8; 32],
    pub fee: u64,
}

/// The prefix that marks a hand-over's cost evidence among every lane's (`node_runtime::reserve_cost_tick` tries each judge).
const HANDOVER_COST_TAG: &[u8] = b"musdm.zec.handover-cost.v1";

impl HandoverCost {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = HANDOVER_COST_TAG.to_vec();
        b.extend_from_slice(&postcard::to_stdvec(self).unwrap_or_default());
        b
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<HandoverCost> {
        crate::chain_object::decode_exact(bytes.strip_prefix(HANDOVER_COST_TAG)?)
    }
}

/// ⭐ A-F334 — THE FEE A HAND-OVER PAID, judged on this custodian's own view of the RECEIVING key (`moved`, zec-light's
/// `vault_moved` of the transaction): mined at least `zec_watch::CONFIRMATIONS` deep within what that view has scanned, its fee read
/// from its own raw bytes equal to the evidence's and never above ZIP 317's for its actions, and it paid the receiving key a note at
/// the hand-over's address (`diversifier_hex`, that key's own derivation) carrying exactly the hand-over's memo. No view of the
/// giving key is needed, so a custodian new to the vault judges it as well as one that signed it. `Some(fee)` when all hold.
#[must_use]
pub fn judge_handover_cost(e: &HandoverCost, moved: &serde_json::Value, diversifier_hex: &str) -> Option<u64> {
    let (mined, scanned) = (moved["mined_height"].as_u64()?, moved["scanned_height"].as_u64()?);
    if scanned.saturating_sub(mined).saturating_add(1) < crate::zec_watch::CONFIRMATIONS {
        return None;
    }
    judge_handover_paid(e, moved, diversifier_hex)
}

/// ⭐ A-F334 v2 — [`judge_handover_cost`] at ANY depth: mined within what the receiving key's view has scanned, the fee its own bytes
/// show, and a note at the hand-over's address carrying the hand-over's memo. The memo alone proves nothing: it is a public function
/// of the two keys, and anyone may send it to an address of the receiving key they know (a deposit address), at a fee of their
/// choosing; the hand-over's address is that key's own derivation, never published (the hand-over is shielded). What
/// `handovers_seen` lists, so a stranger's note is never in flight and never holds a key's retire.
#[must_use]
pub fn judge_handover_paid(e: &HandoverCost, moved: &serde_json::Value, diversifier_hex: &str) -> Option<u64> {
    if moved["scanned_height"].as_u64()? < moved["mined_height"].as_u64()? {
        return None;
    }
    if e.fee == 0 || moved["fee_zat"].as_u64()? != e.fee || e.fee > zip317_fee(moved["actions"].as_u64()?) {
        return None;
    }
    moved["received"]
        .as_array()?
        .iter()
        .any(|n| {
            n["zat"].as_u64().unwrap_or(0) > 0
                && n["diversifier_hex"].as_str().is_some_and(|d| d.eq_ignore_ascii_case(diversifier_hex))
                && n["memo_hex"].as_str().is_some_and(|m| is_handover_memo(m, &e.old_ak, &e.new_ak))
        })
        .then_some(e.fee)
}

fn book_path() -> PathBuf {
    crate::persist::state_dir().join(format!("zec-book-{}.bin", crate::persist::lane_file_tag()))
}

/// ⭐ A-F334 — the hand-overs this custodian saw ten deep whose fee the chain has not booked yet, by txid: a sibling of the book (its
/// own file, so a book written by an older build still reads), kept until `Class::ReserveCost` books the fee.
fn handover_costs_path() -> PathBuf {
    crate::persist::state_dir().join(format!("zec-handover-costs-{}.bin", crate::persist::lane_file_tag()))
}

struct Slot {
    round: Round,
    since_ms: u64,
    sent: Option<String>,
    /// ⭐ A-F334 — a hand-over round's pair: the giving key, the receiving key's row and key. `None` for a payout.
    handover: Option<([u8; 32], u64, [u8; 32])>,
}

/// What this node knows of its vault's Zcash key: the row, the group key (ak), the view seed, its kept key packages.
struct Keys {
    vault: u32,
    coin: u32,
    since_tick: u64,
    ak: [u8; 32],
    seed: [u8; 32],
    public: frost::keys::PublicKeyPackage,
    mine: BTreeMap<u16, frost::keys::KeyPackage>,
    min: u16,
}

/// ⭐ A-F336 — the vault's current Zcash key as the chain records it (its row and key, public), with this node's view seed of it when
/// it keeps that row. A replaced key's hand-over pays the current key's hand-over address: derived from that seed, else the address
/// the current row's members attest (`DestNote`), so a node that keeps only a replaced row still proposes and signs its hand-over.
struct Dest {
    vault: u32,
    coin: u32,
    since_tick: u64,
    ak: [u8; 32],
    seed: Option<[u8; 32]>,
}

/// ⭐ R7, COINS FIRST (A-F358) — the key every hand-over of this node's vault pays: the current key of the vault that holds its coins
/// ([`Node::vault_coins_to`]): its own, and while its merge is due the RECEIVING vault's. No member of the giving vault keeps that
/// vault's row (`seed` is then `None`): it pays the address the receiving row's members attest (`DestNote`).
fn dest_of(node: &Node, lane: &crate::frost_lane::FrostLane, coin: u32) -> Option<Dest> {
    let vault = node.vault_coins_to(node.vault_here());
    let since_tick = node.peg().vault_key_current(vault)?.since_tick;
    let ak = node.peg().vault_coin_key(vault, since_tick, coin)?;
    let seed = keys_at(node, lane, coin, since_tick).filter(|_| vault == node.vault_here()).map(|k| k.seed);
    Some(Dest { vault, coin, since_tick, ak, seed })
}

/// ⭐ A-F334 / R7 (A-F358) — WHETHER ROW `since` OF VAULT `vault` GIVES into the current row `to_since` of vault `to` (the destination,
/// [`dest_of`]): hands its notes over whole and pays no burn. A row the chain replaced; and while the vault's merge is due every row
/// of it, the current one too (`to` is then the receiving vault). The one rule the proposer, every signer and the attesters read.
fn gives(node: &Node, vault: u32, since: u64, to: u32, to_since: u64) -> bool {
    let replaced = || node.peg().vault_keys(vault).iter().any(|row| row.since_tick == since && row.replaced_tick.is_some());
    (vault, since) != (to, to_since) && (to != vault || replaced())
}

/// ⭐ A-F336 / R7 (A-F358) — WHETHER AN ATTESTATION for row `old` of vault `vault` on row `new` is live on this node: `new` is the
/// current row of the vault that holds `vault`'s coins ([`Node::vault_coins_to`]), `old` gives into it ([`gives`]), and this node
/// sits in one of the two vaults (a merge's attesters sit in the receiving vault, its givers in the retiring one: each keeps and
/// relays the other's notes).
fn dest_live(node: &Node, vault: u32, old: u64, new: u64) -> bool {
    let (here, to) = (node.vault_here(), node.vault_coins_to(vault));
    (here == vault || here == to) && node.peg().vault_key_current(to).is_some_and(|r| r.since_tick == new) && gives(node, vault, old, to, new)
}

/// ⭐ A-F336 / R7 (A-F358) — every live row that gives into `cur` (its vault's current row), as `(vault, start tick)`: each replaced
/// row of `cur`'s vault, and while a merge INTO that vault is due every live row of the retiring vault ([`gives`]).
/// O1-INFINITY-REVIEWED: the live rows of at most two vaults
fn giving_into(node: &Node, cur: &Dest) -> Vec<(u32, u64)> {
    let from = node.vault_merge_due().filter(|(_, into)| *into == cur.vault).map(|(from, _)| from);
    let rows = std::iter::once(cur.vault).chain(from).flat_map(|v| node.peg().vault_keys(v).iter().map(move |r| (v, r.since_tick)));
    rows.filter(|(v, s)| gives(node, *v, *s, cur.vault, cur.since_tick)).collect()
}

/// ⭐ R7, COINS FIRST (A-F358) — A MERGE HAND-OVER'S FEE on the GIVING key's own view (`moved`, zec-light's `vault_moved` of a send
/// that view lists under the merge memo, [`merge_memo`]): mined within what the view has scanned, its fee read from its own raw bytes
/// equal to the evidence's and never above ZIP 317's for its actions, and nothing of value returned to the giving key (a hand-over
/// has no change). `Some(ten deep)` when all hold. No member of the retiring vault views the receiving key, and the reserve-cost
/// door counts only the retiring vault's custodians (whose ledger the fee is booked on): this is how they see it paid, as Monero's
/// merge sweep is seen sent. Where the coins went is the receiving vault's to see before it accepts the ledgers.
#[must_use]
pub fn judge_merge_sent(e: &HandoverCost, moved: &serde_json::Value) -> Option<bool> {
    let (mined, scanned, actions) = (moved["mined_height"].as_u64()?, moved["scanned_height"].as_u64()?, moved["actions"].as_u64()?);
    let change = moved["received"].as_array()?.iter().any(|n| n["zat"].as_u64().unwrap_or(0) > 0);
    if scanned < mined || change || e.fee == 0 || moved["fee_zat"].as_u64()? != e.fee || e.fee > zip317_fee(actions) {
        return None;
    }
    Some(scanned.saturating_sub(mined).saturating_add(1) >= crate::zec_watch::CONFIRMATIONS)
}

/// ⭐ R7 (A-F358) — the live keys of the vault that holds vault `vault`'s coins while its merge is due, as `(row, key)`; none when no
/// merge of `vault` is due. A merge's hand-over pays the receiving vault's current key; one sent before that vault rotated stays
/// judged while the row it paid is live.
fn merge_targets(node: &Node, vault: u32, coin: u32) -> Vec<(u64, [u8; 32])> {
    let to = node.vault_coins_to(vault);
    let rows = node.peg().vault_keys(to).iter().filter(|_| to != vault);
    rows.filter_map(|r| Some((r.since_tick, node.peg().vault_coin_key(to, r.since_tick, coin)?))).collect()
}

/// ⭐ R7, COINS FIRST (A-F358) — THE MERGE HAND-OVERS THIS NODE'S OWN VIEWS SHOW, from chain state alone: while its vault's merge is
/// due, every MINED send of a live key of its vault carrying the merge memo into a live key of the receiving vault (zec-light's
/// `vault_tagged`), judged on that giving key's own view ([`judge_merge_sent`]): `(evidence, ten deep)`. One the chain has booked is
/// skipped.
/// O1-INFINITY-REVIEWED: the vault's live keys times the receiving vault's, and per pair its merge sends not yet booked
fn merge_handovers_seen(node: &Node, views: &[LiveKey]) -> Vec<(HandoverCost, bool)> {
    let (vault, coin, ledger) = (node.vault_here(), crate::peg::COIN_ZEC_ASSET_ID, node.ledger_here(crate::peg::ZEC_PEG_ASSET_ID));
    let mut seen = Vec::new();
    for (new_since, new_ak) in merge_targets(node, vault, coin) {
        for from in views {
            let Some(found) = view_of(from, "vault_tagged", serde_json::json!({ "memo_hex": merge_memo(&from.ak, &new_ak) })) else { continue };
            for txid in found["found"].as_array().into_iter().flatten().filter_map(|f| f["txid"].as_str().and_then(unhex32)) {
                let Some(moved) = view_of(from, "vault_moved", serde_json::json!({ "txid": hex(&txid) })).filter(|_| !node.reserve_cost_booked(ledger, &txid)) else { continue };
                let e = HandoverCost { vault, old_ak: from.ak, new_since, new_ak, txid, fee: moved["fee_zat"].as_u64().unwrap_or(0) };
                if let Some(deep) = judge_merge_sent(&e, &moved) {
                    seen.push((e, deep));
                }
            }
        }
    }
    seen
}

/// ⭐ A-F334 — the fee of a hand-over `e` into a live key of this vault as this custodian's own view of that RECEIVING key judges it
/// ([`judge_handover_cost`]); `None` for a receiving key the chain does not record in this vault or this node holds no view of.
fn receiving_fee(node: &Node, e: &HandoverCost) -> Option<u64> {
    let coin = crate::peg::COIN_ZEC_ASSET_ID;
    if node.peg().vault_coin_key(e.vault, e.new_since, coin) != Some(e.new_ak) {
        return None;
    }
    let key = LiveKey { ak: e.new_ak, seed: crate::frost_lane::view_seed(e.vault, e.new_since, coin)?, since_tick: e.new_since };
    let at = view_of(&key, "vault_address", serde_json::json!({ "tag_hex": hex(&handover_leg(&e.old_ak, &e.new_ak)) }))?;
    let moved = view_of(&key, "vault_moved", serde_json::json!({ "txid": hex(&e.txid) }))?;
    judge_handover_cost(e, &moved, at["diversifier_hex"].as_str()?)
}

/// ⭐ R7, COINS FIRST (A-F358) — the fee of a merge's hand-over `e` as this custodian's own view of the GIVING key judges it, ten deep:
/// `e` names a live key of this vault as the giver and a live key of the receiving vault while this vault's merge is due
/// ([`merge_targets`]), that giver's own view lists the send under the merge memo, and [`judge_merge_sent`] holds. `None` otherwise.
fn merge_fee(node: &Node, e: &HandoverCost) -> Option<u64> {
    let coin = crate::peg::COIN_ZEC_ASSET_ID;
    if !merge_targets(node, e.vault, coin).contains(&(e.new_since, e.new_ak)) {
        return None;
    }
    let row = node.peg().vault_keys(e.vault).iter().find(|r| node.peg().vault_coin_key(e.vault, r.since_tick, coin) == Some(e.old_ak))?;
    let from = LiveKey { ak: e.old_ak, seed: crate::frost_lane::view_seed(e.vault, row.since_tick, coin)?, since_tick: row.since_tick };
    let found = view_of(&from, "vault_tagged", serde_json::json!({ "memo_hex": merge_memo(&e.old_ak, &e.new_ak) }))?;
    let named = found["found"].as_array()?.iter().any(|f| f["txid"].as_str().and_then(unhex32) == Some(e.txid));
    let moved = view_of(&from, "vault_moved", serde_json::json!({ "txid": hex(&e.txid) }))?;
    (named && judge_merge_sent(e, &moved)?).then_some(e.fee)
}

/// ⭐ A-F336 — whether this node keeps packages of any live row of its vault: the lane runs on such a node only.
/// O1-INFINITY-REVIEWED: the live rows only (a replaced row retires once handed over)
fn keeps_a_row(node: &Node, lane: &crate::frost_lane::FrostLane, coin: u32) -> bool {
    let vault = node.vault_here();
    node.peg().vault_keys(vault).iter().any(|r| lane.kept(vault, r.since_tick, coin).is_some())
}

/// The most bytes an attestation carries (an Orchard address, an ML-DSA key and its signature).
pub const DEST_NOTE_MAX: usize = 16 * 1024;

/// ⭐ A-F336 — how often a node relays an attestation it already holds once more: a member that restarted (or sits beyond the
/// attesting members' own links) has it within this a hop. At most one copy a member and replaced row this often.
pub const DEST_RELAY_MS: u64 = 6 * POLL_MS;

/// ⭐ A-F336 — A CURRENT-ROW MEMBER'S ATTESTATION of the hand-over address of a replaced row's key on the current key, signed by its
/// validator key (ML-DSA). A member of the replaced row that keeps no current-row package cannot derive that address (it comes from
/// the current key's view seed); it pays the hand-over to the one address the current row's threshold of slots attests: the quorum
/// that controls the current key's coins anyway, so no new trust.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestNote {
    pub vault: u32,
    pub old_since: u64,
    pub new_since: u64,
    pub address: String,
    pub member: [u8; 32],
    pub pubkey: Vec<u8>,
    pub sig: Vec<u8>,
}

impl DestNote {
    /// what the member signs: both rows and both recorded keys, itself and the address
    fn statement(&self, old_ak: &[u8; 32], new_ak: &[u8; 32]) -> Vec<u8> {
        let mut m = crate::pqauth::node_statement(b"musdm.zec.handover.dest.v1");
        m.extend_from_slice(&self.vault.to_le_bytes());
        m.extend_from_slice(&self.old_since.to_le_bytes());
        m.extend_from_slice(&self.new_since.to_le_bytes());
        m.extend_from_slice(old_ak);
        m.extend_from_slice(new_ak);
        m.extend_from_slice(&self.member);
        m.extend_from_slice(self.address.as_bytes());
        m
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).unwrap_or_default()
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<DestNote> {
        if bytes.len() > DEST_NOTE_MAX {
            return None;
        }
        crate::chain_object::decode_exact(bytes)
    }
}

/// ⭐ A-F359 v4 — THE LOCK ID OF VAULT `from`'S ZCASH PART, derived by both vaults from the carve's slot alone
/// (`Node::rebalance_coin_seed`): the one leg a round moving the part names, and the giving custodian's lock on it (F4). `None`
/// without a slot.
#[must_use]
pub fn rebalance_leg_id(node: &Node, from: u32) -> Option<[u8; 32]> {
    let seed = node.rebalance_coin_seed(from, "ZEC")?;
    Some(*blake3::Hasher::new_derive_key("musdm.zec.rebalance-leg.v1").update(&seed).finalize().as_bytes())
}

/// ⭐ A-F359 v4 — the tag of the receiving key's diversified address a part pays (zec-light `vault_address`), from the slot's coin
/// seed `seed`: one address a part, which only the receiving key's view derives.
#[must_use]
pub fn rebalance_tag(seed: &[u8; 32]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key("musdm.zec.rebalance-tag.v1").update(seed).finalize().as_bytes()
}

/// ⭐ A-F359 v4 — the bytes every part move's memo carries after ZIP 302's `0xFF`: a payout's memo carries its leg's tag under a view
/// seed there and a hand-over's its pair's head, so a memo is read as a part move's by these alone.
fn part_memo_head() -> [u8; 16] {
    let h = blake3::Hasher::new_derive_key("musdm.zec.rebalance-memo.v1").finalize();
    let mut head = [0u8; 16];
    head.copy_from_slice(&h.as_bytes()[..16]);
    head
}

/// ⭐ A-F359 v4 — THE MEMO A PART MOVE CARRIES: `0xFF`, [`part_memo_head`], then the slot's coin seed, zero-padded to Zcash's 512 bytes,
/// as hex. Every giving custodian checks it before it signs (`ZecPayoutLane::judge_part_move`); the paying key's view lists the move
/// under it (zec-light `vault_tagged`), the receiving key's view the arrival (`vault_received_tagged`).
#[must_use]
pub fn part_memo(seed: &[u8; 32]) -> String {
    let mut m = [0u8; 512];
    m[0] = 0xFF;
    m[1..17].copy_from_slice(&part_memo_head());
    m[17..49].copy_from_slice(seed);
    hex(&m)
}

/// ⭐ A-F359 v4 — vault `from`'s Zcash part in zatoshis: the opening this custodian holds of the slot's ZEC leg (the giver's carve, the
/// receiver's hand-off: one commitment); `None` without one, or for an empty part.
/// CHAIN-OBJECT: the carve's slot, its ZEC leg's commitment opened by this custodian's own record of it.
fn part_zat(node: &Node, from: u32) -> Option<u64> {
    let part = node.rebalance_part_held(from, crate::peg::ZEC_PEG_ASSET_ID)?;
    u64::try_from(part.0).ok().filter(|z| *z > 0)
}

/// ⭐ A-F359 v4 — the bytes every part attestation starts with: five `0xFF`, which no [`DestNote`] can (its first field, a vault number,
/// would be a varint longer than a `u32` takes), so the two ride one message (`WireMsg::ZecDest`) and never read as each other.
const PART_NOTE_TAG: &[u8] = b"\xFF\xFF\xFF\xFF\xFFmusdm.zec.part-dest.v1";

/// ⭐ A-F359 v4 — A RECEIVING-VAULT MEMBER'S ATTESTATION OF WHERE VAULT `from`'S ZCASH PART IS PAID: the address its own view of the key its
/// vault consented to (`Node::rebalance_send_key`, row `key_since`) derives at the part's tag ([`rebalance_tag`]), signed by its
/// validator key (ML-DSA). No giving custodian holds that key's view seed, so the giving vault pays the one address the receiving
/// row's threshold of slots attests: the quorum that controls that key's coins anyway, so no new trust.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PartNote {
    pub from: u32,
    pub key_since: u64,
    pub address: String,
    pub member: [u8; 32],
    pub pubkey: Vec<u8>,
    pub sig: Vec<u8>,
}

impl PartNote {
    /// what the member signs: the giving vault, the receiving row and its recorded key, the part's coin seed, itself and the address
    fn statement(&self, to_ak: &[u8; 32], seed: &[u8; 32]) -> Vec<u8> {
        let mut m = crate::pqauth::node_statement(b"musdm.zec.rebalance.dest.v1");
        m.extend_from_slice(&self.from.to_le_bytes());
        m.extend_from_slice(&self.key_since.to_le_bytes());
        m.extend_from_slice(to_ak);
        m.extend_from_slice(seed);
        m.extend_from_slice(&self.member);
        m.extend_from_slice(self.address.as_bytes());
        m
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = PART_NOTE_TAG.to_vec();
        b.extend_from_slice(&postcard::to_stdvec(self).unwrap_or_default());
        b
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<PartNote> {
        if bytes.len() > DEST_NOTE_MAX {
            return None;
        }
        crate::chain_object::decode_exact(bytes.strip_prefix(PART_NOTE_TAG)?)
    }
}

/// ⭐ A-F359 v4 — WHETHER AN ATTESTATION for vault `from`'s part on row `key_since` is live on this node, and what it is judged under: vault
/// `from` has a part at rest with a Zcash leg, the receiving vault consented to row `key_since` and it is still that vault's current key
/// (`Node::rebalance_send_key`), and this node sits in one of the two vaults. `(the receiving vault, that row's key, the coin seed)`.
fn part_dest_live(node: &Node, from: u32, key_since: u64) -> Option<(u32, [u8; 32], [u8; 32])> {
    let slot = node.peg().vault_part(from)?;
    let here = node.vault_here();
    if !slot.legs.iter().any(|l| l.asset == crate::peg::ZEC_PEG_ASSET_ID) || (here != from && here != slot.into) {
        return None;
    }
    let key = node.rebalance_send_key(from).filter(|k| k.since_tick == key_since)?;
    Some((slot.into, node.peg().vault_coin_key(slot.into, key.since_tick, crate::peg::COIN_ZEC_ASSET_ID)?, node.rebalance_coin_seed(from, "ZEC")?))
}

/// ⭐ A-F336 / A-F359 v4 — THE ONE ADDRESS members holding at least `min` of `slots` attest in `held` (each member's latest note counts
/// once, by its slots), or `None`: fewer, or two addresses each so attested. The one rule a hand-over's and a part's attestations meet.
fn threshold_address(slots: &[([u8; 32], u16, u16)], min: u16, held: &BTreeMap<[u8; 32], (String, u64)>) -> Option<String> {
    let mut weight: BTreeMap<&str, u32> = BTreeMap::new();
    for (member, (address, _)) in held {
        if let Some((_, _, count)) = slots.iter().find(|(m, _, _)| m == member) {
            *weight.entry(address.as_str()).or_insert(0) += u32::from(*count);
        }
    }
    let mut met = weight.into_iter().filter(|(_, w)| *w >= u32::from(min));
    let (address, _) = met.next()?;
    met.next().is_none().then(|| address.to_string())
}

/// ⭐ A-F359 v4 — A PART MOVE'S FEE, the evidence a giving custodian judges before it signs the `Class::ReserveCost` that books it
/// (`ZecPayoutLane::judge_cost`): the giving vault, the key that paid, the slot's coin seed (its memo's), the Zcash transaction and
/// its fee. Judged on the paying key's view alone, so it stays judgeable after the slot closes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartCost {
    pub vault: u32,
    pub ak: [u8; 32],
    pub seed: [u8; 32],
    /// the Zcash txid as zec-light writes it (hex of its display bytes)
    pub txid: [u8; 32],
    pub fee: u64,
}

/// The prefix that marks a part move's cost evidence among every lane's (`node_runtime::reserve_cost_tick` tries each judge).
const PART_COST_TAG: &[u8] = b"musdm.zec.part-cost.v1";

impl PartCost {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = PART_COST_TAG.to_vec();
        b.extend_from_slice(&postcard::to_stdvec(self).unwrap_or_default());
        b
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<PartCost> {
        crate::chain_object::decode_exact(bytes.strip_prefix(PART_COST_TAG)?)
    }
}

/// ⭐ A-F359 v4 — `(vault, txid, fee)` of custody-move cost evidence of either kind (a hand-over's, a part move's), or `None`.
fn cost_of(evidence: &[u8]) -> Option<(u32, [u8; 32], u64)> {
    HandoverCost::decode(evidence).map(|e| (e.vault, e.txid, e.fee)).or_else(|| PartCost::decode(evidence).map(|e| (e.vault, e.txid, e.fee)))
}

/// ⭐ A-F359 v4 — THE FEE A PART MOVE PAID, judged on this custodian's own view of the PAYING key (`moved`, zec-light's `vault_moved` of a
/// send that view lists under the part's memo): mined at least `zec_watch::CONFIRMATIONS` deep within what the view scanned, its fee
/// read from its own bytes equal to the evidence's, above nothing and never above ZIP 317's for its actions. Only the vault's own key
/// sends from its notes and every signer checked the memo first (a payout carries its leg's tag, a hand-over its pair's), so a send
/// listed under a part's memo is custody's own move, and its fee custody's. `Some(fee)` when all hold.
#[must_use]
pub fn judge_part_fee(e: &PartCost, moved: &serde_json::Value) -> Option<u64> {
    let (mined, scanned, actions) = (moved["mined_height"].as_u64()?, moved["scanned_height"].as_u64()?, moved["actions"].as_u64()?);
    if scanned < mined || scanned.saturating_sub(mined).saturating_add(1) < crate::zec_watch::CONFIRMATIONS {
        return None;
    }
    (e.fee > 0 && moved["fee_zat"].as_u64()? == e.fee && e.fee <= zip317_fee(actions)).then_some(e.fee)
}

/// ⭐ A-F359 v4 — the fee of part move `e` as this custodian's own view of the PAYING key judges it ([`judge_part_fee`]): `e` names a key
/// the chain records in this vault, and that key's view lists the send under the part's memo. `None` otherwise.
fn part_fee(node: &Node, e: &PartCost) -> Option<u64> {
    let coin = crate::peg::COIN_ZEC_ASSET_ID;
    let row = node.peg().vault_keys(e.vault).iter().find(|r| node.peg().vault_coin_key(e.vault, r.since_tick, coin) == Some(e.ak))?;
    let from = LiveKey { ak: e.ak, seed: crate::frost_lane::view_seed(e.vault, row.since_tick, coin)?, since_tick: row.since_tick };
    let found = view_of(&from, "vault_tagged", serde_json::json!({ "memo_hex": part_memo(&e.seed) }))?;
    let named = found["found"].as_array()?.iter().any(|f| f["txid"].as_str().and_then(unhex32) == Some(e.txid));
    let moved = view_of(&from, "vault_moved", serde_json::json!({ "txid": hex(&e.txid) }))?;
    (named && judge_part_fee(e, &moved).is_some()).then_some(e.fee)
}

/// ⭐ A-F359 v4 — a note of exactly `part` zatoshis at the part's address (`diversifier_hex`, the receiving key's own derivation at the
/// part's tag) carrying the part's memo, in a transaction mined at least `zec_watch::CONFIRMATIONS` deep within what the receiving
/// key's view scanned (`moved`, its `vault_moved`). What a receiving custodian takes the part on.
fn part_received(moved: &serde_json::Value, diversifier_hex: &str, part: u64, memo: &str) -> bool {
    let deep = match (moved["mined_height"].as_u64(), moved["scanned_height"].as_u64()) {
        (Some(mined), Some(scanned)) => scanned >= mined && scanned.saturating_sub(mined).saturating_add(1) >= crate::zec_watch::CONFIRMATIONS,
        _ => false,
    };
    deep && moved["received"].as_array().into_iter().flatten().any(|n| {
        n["zat"].as_u64() == Some(part)
            && n["diversifier_hex"].as_str().is_some_and(|d| d.eq_ignore_ascii_case(diversifier_hex))
            && n["memo_hex"].as_str().is_some_and(|m| m.eq_ignore_ascii_case(memo))
    })
}

/// ⭐ A-F359 v4 — every round this custodian committed to of one part: the slot's coin seed and, by round id, `(txid, expiry height,
/// the key row that spends)` its own reading of the round's PCZT named.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PartRecord {
    seed: [u8; 32],
    rounds: BTreeMap<[u8; 32], (String, u64, u64)>,
}

/// ⭐ A-F359 v4 — what this poll's look under one part's memo found in the vault's live views: the moves listed (by txid: the paying
/// key, the fee its bytes show once its store holds it whole, the height it was mined at once ten deep), and whether every view
/// answered, scanned to its tip.
#[derive(Clone, Debug, Default)]
struct PartFound {
    seed: [u8; 32],
    whole: bool,
    moves: BTreeMap<[u8; 32], ([u8; 32], Option<u64>, Option<u64>)>,
}

/// ⭐ A-F359 v4 — whether a round's transaction can still change anything, in the live views (`tx_in`): `Some(Some(height))` mined
/// there, `zec_watch::CONFIRMATIONS` deep; `Some(None)` unmined where every view scanned that far past its expiry height (Zcash mines
/// nothing after it); `None` otherwise, or when the key row that spends it (`row`) has no live view here.
fn round_final(views: &[LiveKey], txid: &str, expiry: u64, row: u64) -> Option<Option<u64>> {
    if !views.iter().any(|v| v.since_tick == row) {
        return None;
    }
    let status = tx_in(views, txid)?;
    let tip = status["tip"].as_u64()?;
    match status["mined_height"].as_u64() {
        Some(h) => (tip >= h && tip.saturating_sub(h).saturating_add(1) >= crate::zec_watch::CONFIRMATIONS).then_some(Some(h)),
        None => (expiry > 0 && tip >= expiry.saturating_add(crate::zec_watch::CONFIRMATIONS)).then_some(None),
    }
}

/// ⭐ A-F359 v4 — the part rounds' file: each part lock's rounds ([`PartRecord`]), written before the commit that takes the lock.
fn part_rounds_path() -> PathBuf {
    crate::persist::state_dir().join(format!("zec-parts-{}.bin", crate::persist::lane_file_tag()))
}

/// ⭐ A-F359 v4 — WHAT THIS LANE KNOWS OF THE REBALANCE PARTS its vault gives or takes (their Zcash legs).
/// O1-FOOTPRINT-REVIEWED: this vault's one part at rest, the parts at rest FOR it (at most one a giving vault), and a part's rounds until
/// none can change anything (`ZecPayoutLane::release_dead_parts`)
#[derive(Default)]
struct PartState {
    /// CACHE-ONLY: the rounds that move this vault's part (`ZecPayoutLane::judge_part_move` marks them; `settle` leaves them alone)
    marked: BTreeSet<[u8; 32]>,
    /// by a part's lock id, every round this custodian committed to ([`PartRecord`]): its own file ([`part_rounds_path`]), so a restart
    /// still shows each round dead before the lock goes
    rounds: BTreeMap<[u8; 32], PartRecord>,
    /// CACHE-ONLY: the receiving row's members' attested part addresses ([`PartNote`]), by (giving vault, receiving row): each member's
    /// latest address and when this node last relayed it. RAM only (the members attest every poll).
    dests: BTreeMap<(u32, u64), BTreeMap<[u8; 32], (String, u64)>>,
    /// CACHE-ONLY: the parts for this vault its own views showed arriving, by lock id (`ZecPayoutLane::check_part_arrivals`)
    seen: BTreeSet<[u8; 32]>,
    /// CACHE-ONLY: this poll's look under each part's memo, by lock id: this vault's part at rest and every part with rounds recorded
    found: BTreeMap<[u8; 32], PartFound>,
}

impl PartState {
    fn open() -> Self {
        let rounds = crate::keystore::read_key_file(&part_rounds_path()).ok().and_then(|b| crate::chain_object::decode_exact(&b)).unwrap_or_default();
        PartState { rounds, ..PartState::default() }
    }
}

/// ⭐ A-F334 — what this node holds of its vault's Zcash key of row `since_tick` (the current one, or a replaced one a hand-over
/// spends from): the chain's recorded key, this node's view seed and its kept packages for it. `None` off that row's members, or
/// for packages not of the key the chain recorded.
fn keys_at(node: &Node, lane: &crate::frost_lane::FrostLane, coin: u32, since_tick: u64) -> Option<Keys> {
    let vault = node.vault_here();
    let row = node.peg().vault_keys(vault).iter().find(|r| r.since_tick == since_tick)?;
    let recorded = node.peg().vault_coin_key(vault, row.since_tick, coin)?;
    let kept = lane.kept(vault, row.since_tick, coin)?;
    if kept.group != recorded {
        return None; // this node's packages are not of the key the chain recorded
    }
    let seed = crate::frost_lane::view_seed(vault, row.since_tick, coin)?;
    let public = frost::keys::PublicKeyPackage::deserialize(&kept.public).ok()?;
    let mine = kept.slots.iter().filter_map(|(s, b)| Some((*s, frost::keys::KeyPackage::deserialize(b).ok()?))).collect();
    let (_, min) = crate::frost_lane::slots_of(row)?;
    Some(Keys { vault, coin, since_tick: row.since_tick, ak: recorded, seed, public, mine, min })
}

/// ⭐ A-F334 — the hand-over address of the giving key `old_ak` on the receiving key (`to_ak`, row `to_since`, this node's view seed
/// of it): zec-light `vault_address` at the tag `handover_leg`, as this node's own view of the receiving key derives it.
fn handover_address(to_ak: &[u8; 32], to_seed: &[u8; 32], to_since: u64, old_ak: &[u8; 32]) -> Option<String> {
    crate::zec_watch::vault_address(to_ak, to_seed, to_since, &handover_leg(old_ak, to_ak))
}

/// ⭐ A-F319 v13 (Codex REVIEW 3482298e33b6d0cb) — A VAULT KEY WHOSE VIEW THIS NODE READS: every live key row of its vault (the current
/// one and every one not yet retired, each with its recorded Zcash key and this custodian's view seed), so a payout an earlier key
/// made is still found, in that key's own view, after the vault rotated.
pub struct LiveKey {
    pub ak: [u8; 32],
    pub seed: [u8; 32],
    pub since_tick: u64,
}

/// The vault's live Zcash keys this node holds view seeds for, the current key first.
fn view_keys(node: &Node, coin: u32) -> Vec<LiveKey> {
    let vault = node.vault_here();
    let mut rows: Vec<LiveKey> = node
        .peg()
        .vault_keys(vault)
        .iter()
        .filter_map(|r| Some(LiveKey { ak: node.peg().vault_coin_key(vault, r.since_tick, coin)?, seed: crate::frost_lane::view_seed(vault, r.since_tick, coin)?, since_tick: r.since_tick }))
        .collect();
    rows.sort_by(|a, b| b.since_tick.cmp(&a.since_tick));
    rows
}

/// One vault key's view, called by name (zec-light keeps one store a key).
fn view_of(key: &LiveKey, method: &str, mut params: serde_json::Value) -> Option<serde_json::Value> {
    params["ak_hex"] = serde_json::json!(hex(&key.ak));
    params["vault_seed_hex"] = serde_json::json!(hex(&key.seed));
    view_call(method, params)
}

/// ⭐ A-F351 — the deposits minted to a key whose release the chain still owes, from the notes its own view received
/// (`vault_received`): each note's address (zec-light names it in the spelling `vault_address` serves, the one a mint takes) as its
/// replay id (`peg::deposit_id_for_reserve_address`), several notes to one address once. A note at an address never minted (a
/// hand-over's, a late deposit's) names nothing. (Codex REVIEW 13ee93c594f0b8f8) AN UNKNOWN LIST IS NEVER AN EMPTY ONE: the second
/// answer says whether every note named its address; a note listed without one (an older zec-light, an address not derived) leaves
/// the list incomplete, so the caller holds the key open until a view that names them all.
fn minted_deposits(node: &Node, notes: &[serde_json::Value]) -> (BTreeSet<[u8; 32]>, bool) {
    let named: Vec<&str> = notes.iter().filter_map(|n| n["address"].as_str()).collect();
    let ids = named.iter().map(|a| crate::peg::deposit_id_for_reserve_address(a)).filter(|d| node.deposit_swept_release(d).is_some()).collect();
    (ids, named.len() == notes.len())
}

/// ⭐ A-F319 v13 (Codex REVIEW 917eb564b150bb80) — A PAYOUT'S READING ACROSS EVERY LIVE KEY'S VIEW, qualified by how far each view
/// has scanned EVERY block (`scanned_height`), never by the chain tip alone. `tip` in the answer is that coverage. MINED: a view
/// saw it mined, and `tip` is the height that view has scanned through, so its depth counts only blocks it scanned (the most
/// scanned such view when more than one saw it). UNMINED: no view saw it, and `tip` is the LOWEST height every view has scanned
/// through, so absence (and a lapse past its expiry) is taken only where every view looked: a view still catching up holds it
/// pending. In any key order the same answer. `None` when any view does not answer or does not say how far it scanned
/// (UNKNOWN IS HELD).
fn tx_in(views: &[LiveKey], txid: &str) -> Option<serde_json::Value> {
    let (mut covered, mut seen): (Option<u64>, Option<(u64, u64)>) = (None, None);
    for k in views {
        let a = view_of(k, "vault_tx", serde_json::json!({ "txid": txid }))?;
        let scanned = a["scanned_height"].as_u64()?;
        covered = Some(covered.map_or(scanned, |c| c.min(scanned)));
        if let Some(h) = a["mined_height"].as_u64() {
            seen = seen.max(Some((scanned, h)));
        }
    }
    match (seen, covered) {
        (Some((scanned, h)), _) => Some(serde_json::json!({ "mined_height": h, "tip": scanned })),
        (None, Some(c)) => Some(serde_json::json!({ "mined_height": null, "tip": c })),
        (None, None) => None,
    }
}

/// ⭐ A-F334 — IS A REPLACED KEY HANDED OVER, by its own view (`answer`, zec-light's `vault_balance` with `sweep_to`): scanned to its
/// tip, no note worth moving held by a spend still on its way (`spending_count`: a hand-over or payout in flight), and nothing the
/// sweep would move now (`sweep_zat`, zec-light's one decider of "worth moving", the same that builds the hand-over). What is left
/// is dust (a note no bigger than the action that spends it) or notes whose sum does not pay a fee: moving it would cost the vault
/// more than it holds. A note still arriving is not waited for: once the key's mint window closed (the retire gate's first
/// condition) none can be a deposit the books count, and the key pays nobody, so it makes no change; a gift that matures later and
/// is worth moving is moved, to the vault's gain. `false` for an answer that is not whole.
fn key_clear(answer: Option<&serde_json::Value>) -> bool {
    answer.is_some_and(|a| {
        a["spending_count"].as_u64() == Some(0) && a["sweep_zat"].as_u64() == Some(0) && a["scanned_height"].as_u64().zip(a["tip"].as_u64()).is_some_and(|(s, t)| s >= t)
    })
}

/// ⭐ A-F334 v2 — the key rows of every hand-over in `unbooked` (`ZecPayoutLane::handovers_unbooked`): the row that received it and
/// the live row whose key gave it. None of them may retire before the chain books the fee (`replaced_clear`).
fn handover_rows(node: &Node, coin: u32, unbooked: &BTreeMap<[u8; 32], HandoverCost>) -> BTreeSet<u64> {
    let vault = node.vault_here();
    let rows = node.peg().vault_keys(vault);
    // O1-INFINITY-REVIEWED: the hand-overs in flight (at most one per replaced key at a time) times the vault's live key rows
    unbooked
        .values()
        .flat_map(|e| std::iter::once(e.new_since).chain(rows.iter().filter(|r| node.peg().vault_coin_key(vault, r.since_tick, coin) == Some(e.old_ak)).map(|r| r.since_tick)))
        .collect()
}

/// ⭐ A-F334 — CACHE-ONLY: for each REPLACED key `replaced` (by since_tick) of `vault`, whether this custodian reads it handed over:
/// by its own view of that key when it holds one (`key_clear` of its answer in `answers`, aligned with `views`); a custodian with no
/// view of it (one new to the vault since) by whether the vault's CURRENT key alone holds everything the books count and owe
/// (`covered`: `vault_short` over the current key's own reading is clear), so then nothing the books count can be under any
/// replaced key. ⭐ A-F334 v2: never a key that gave or received a hand-over whose fee the chain has not booked (`moving`, from
/// `handover_rows`): the booking judges the receiving key's own view, and every node finds the hand-over again from the pair's two
/// live keys alone (`handovers_seen`), so both outlive the booking. What the node's retire gate reads for ZEC
/// (`Node::set_replaced_coin_view`). ⭐ A-F339 v4 ZEC: and only a key `accounted` holds (`ZecPayoutLane::accounted`: named where a
/// walk can learn it again, or read as never paying out).
fn replaced_clear(
    vault: u32,
    replaced: &[u64],
    views: &[LiveKey],
    answers: &[Option<serde_json::Value>],
    covered: bool,
    moving: &BTreeSet<u64>,
    accounted: &BTreeSet<u64>,
) -> BTreeMap<(u32, u64), bool> {
    replaced
        .iter()
        .map(|t| {
            let clear = !moving.contains(t)
                && accounted.contains(t)
                && match views.iter().zip(answers).find(|(v, _)| v.since_tick == *t) {
                    Some((_, a)) => key_clear(a.as_ref()),
                    None => covered,
                };
            ((vault, *t), clear)
        })
        .collect()
}

/// The vault's ZEC across every live key's view as ONE reading: the notes they hold, summed; scanned to the LOWEST of their scan
/// heights; the HIGHEST tip any knows. `vault_short` counts it only when the two meet (every view scanned to the tip), so a view
/// not yet made, still rescanning from its key's birth, or behind, holds the reading. `None` when any view does not answer.
fn combined_balance(answers: Vec<Option<serde_json::Value>>) -> Option<serde_json::Value> {
    let (mut held, mut scanned, mut tip) = (0u64, u64::MAX, 0u64);
    for a in &answers {
        let a = a.as_ref()?;
        held = held.checked_add(a["held_zat"].as_u64()?)?;
        scanned = scanned.min(a["scanned_height"].as_u64()?);
        tip = tip.max(a["tip"].as_u64()?);
    }
    (!answers.is_empty()).then(|| serde_json::json!({ "held_zat": held, "scanned_height": scanned, "tip": tip }))
}

fn view_call(method: &str, params: serde_json::Value) -> Option<serde_json::Value> {
    let url = crate::zec_watch::view_url()?;
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(900)).build();
    let v: serde_json::Value = agent.post(&url).send_json(serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })).ok()?.into_json().ok()?;
    v.get("result").cloned()
}

/// ⭐ A-F319 (DB-122 F6 for Zcash) — this custodian's verdict on its vault's ZEC, from ITS OWN view (`balance`, zec-light's
/// `vault_balance`), recorded on the node:
///   owed  = the reserve its openings of Zcash's two ledgers commit to + `unpaid` (the release of every booked burn whose payout
///           is not mined at or below the scanned height, [`ZecPayoutLane::unpaid_at`])
///   seen  = the vault's unspent Orchard-family notes, spendable or its own change still confirming, at ONE scanned height
///   short = owed > seen (`peg::reserve_short`)
/// EACH PAYOUT IS DEDUCTED EXACTLY ONCE: the chain took a burn's release out of the reserve when it applied the burn, but the vault
/// still owes it until its payout is mined; from then the view no longer counts the spent notes. A deposit is a note of the
/// vault's own key (no sweep step), so it is in `seen` once deep enough to spend, which is before it can mint; value still arriving
/// is never counted. UNKNOWN IS HELD: no answer, a missing field, a view whose scan is behind the tip it knows or below the
/// settlement floor (`floor`: the height of the last burn this node dropped from its book; `None` unknown), an unpaid sum that
/// could not be read, or a reserve this node cannot open whole records HELD, never leaving an older clear verdict standing.
fn report_solvency(node: &mut Node, coin: u32, balance: Option<&serde_json::Value>, unpaid: Option<u128>, floor: Option<u64>, in_flight: u64) {
    let short = vault_short(node, coin, balance, unpaid, floor, in_flight).unwrap_or(true);
    node.set_coin_reserve_solvency_hold(coin, short);
}

/// The verdict [`report_solvency`] records, `None` when the reading does not answer whole. ⭐ A-F334: `in_flight` is the fee of
/// every hand-over this node saw ten deep whose `Class::ReserveCost` the chain has not booked yet (`peg::reserve_short`'s own
/// term: the vault paid it, the reserve does not show it yet).
fn vault_short(node: &Node, coin: u32, balance: Option<&serde_json::Value>, unpaid: Option<u128>, floor: Option<u64>, in_flight: u64) -> Option<bool> {
    let owed = node.custodian_coin_reserve_value(coin)?.checked_add(unpaid?)?;
    let b = balance?;
    let (held, scanned, tip) = (b["held_zat"].as_u64()?, b["scanned_height"].as_u64()?, b["tip"].as_u64()?);
    (scanned == tip && scanned >= floor?).then(|| crate::peg::reserve_short(owed, u128::from(held), u128::from(in_flight)))
}

// One final payment observed on this runtime, only for the wallet fixture.
// Keep the authorized fee separate from the fee actually paid to miners.
#[cfg(all(test, feature = "pins-harness"))]
#[derive(Clone, PartialEq, Eq)]
pub struct FinalSale {
    pub round: [u8; 32],
    pub burn: [u8; 32],
    pub recipient: String,
    pub txid: [u8; 32],
    pub mined: u64,
    pub amount: u64,
    pub fee_limit: u64,
}

#[cfg(all(test, feature = "pins-harness"))]
fn final_sale(book: &ZecBook, r: &Round, followed: Option<&str>, mined: u64) -> Option<FinalSale> {
    let debt = book.obligations.get(&r.leg)?;
    let amount = debt.release_zat.checked_sub(r.fee)?;
    if amount == 0 || r.fee == 0 || mined == 0 { return None; }
    Some(FinalSale { round: r.id(), burn: r.leg, recipient: debt.redeem_to.clone(), txid: unhex32(followed?)?,
        mined, amount, fee_limit: r.fee })
}

/// The lane.
pub struct ZecPayoutLane {
    #[cfg(all(test, feature = "pins-harness"))]
    pub final_sale: Option<FinalSale>,
    book: ZecBook,
    slots: BTreeMap<[u8; 32], Slot>,
    /// this node's round-1 nonces, by (round, slot, spend): made once, used once, dropped after its share
    nonces: BTreeMap<([u8; 32], u16, u32), frost::round1::SigningNonces>,
    /// each round's reading as this node judged it (its own copy of the PCZT)
    readings: BTreeMap<[u8; 32], Reading>,
    last_poll_ms: u64,
    /// A-F319 — CACHE-ONLY: the settlement floor (`node_files::SettleFloor`): the Zcash height this node's own view showed its
    /// last settled payout mined at; the solvency reading refuses a scan below it. Kept beside the book, written before it, with
    /// the txid and expiry (`txid@expiry`) each owed leg's payment is followed by (a released leg stays owed until this node's own
    /// view shows its payment ten deep: v12 by that txid, v13 by the leg's memo, `Self::locate`); unknown (HELD) only when its
    /// record is missing. It decides only this node's own issuance hold.
    floor: crate::node_files::SettleFloor,
    /// ⭐ A-F340 — each booked burn's set nullifier, beside the book (`node_files::BurnTags`): a burn an adopt abandoned is dormant.
    /// O1-FOOTPRINT-REVIEWED: one tag per leg the book holds, the others dropped at each write
    tags: crate::node_files::BurnTags,
    /// ⭐ A-F334 — CACHE-ONLY: the hand-overs this node saw ten deep whose fee the chain has not booked yet, by Zcash txid: each one's
    /// evidence (`HandoverCost::encode`), signed by the cost lane once judged (`Self::judge_cost`) and dropped once booked. Its own
    /// file (`handover_costs_path`), written whenever it changes, so a restart still asks for the fee.
    /// O1-FOOTPRINT-REVIEWED: at most one hand-over a replaced key in flight (`VAULT_KEYS_ALIVE_MAX`), each leaving the moment the
    /// chain books its fee.
    handover_costs: BTreeMap<[u8; 32], Vec<u8>>,
    /// ⭐ A-F336 — CACHE-ONLY: the receiving row's members' attested hand-over addresses (`DestNote`), by (giving vault, giving row,
    /// receiving row): each member's latest address and when this node last relayed it. RAM only (the members attest every poll).
    /// O1-FOOTPRINT-REVIEWED: one address a receiving-row member (at most `VAULT_MAX`) for each live giving row; pruned at every
    /// intake and poll to the attestations still live (`keep_live_dests`)
    dests: BTreeMap<(u32, u64, u64), BTreeMap<[u8; 32], (String, u64)>>,
    /// ⭐ A-F358 — CACHE-ONLY: what a poll of this node's own views showed its vault holding, in zatoshis, with that poll's time
    /// ([`Self::coins_seen`] answers only for the latest poll). O1-FOOTPRINT-REVIEWED: one figure, RAM only
    seen: Option<(u64, u128)>,
    /// ⭐ A-F339 — CACHE-ONLY: the keys a released leg may have been paid from, beside the book (`node_files::PayerRows`): the live
    /// keys, and a retired one while a leg burned before its retirement is owed (its view kept swept meanwhile).
    /// O1-FOOTPRINT-REVIEWED: the vault's live keys and the retired keys a leg the book still owes may have been paid from
    payers: crate::node_files::PayerRows,
    /// ⭐ A-F339 v2 — CACHE-ONLY: the searched key the next walk step reads (each step one key, in turn; `walk_archives`)
    /// O1-FOOTPRINT-REVIEWED: one counter, RAM only
    archive_at: usize,
    /// ⭐ A-F339 v2 — CACHE-ONLY: how far each searched key's hand-over memos were read, and the archives read whose transaction the
    /// chain has not booked yet (`walk_archives`)
    /// O1-FOOTPRINT-REVIEWED: one entry a searched key, RAM only; its pending archives name rows the chain still records
    archive_walks: BTreeMap<[u8; 32], KeyWalk>,
    /// ⭐ A-F339 v3 — CACHE-ONLY: by a trail key, the legs not found whose memo its view, scanned through its tip, did not show this
    /// lap (`locate`); the key is passed on once every such leg's has not (`slide_trail`). RAM only: a restart searches again.
    /// O1-FOOTPRINT-REVIEWED: the trail's keys (at most `PAYER_TRAIL_MAX`), each with legs the book owes
    passed: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    /// ⭐ A-F339 v3 — CACHE-ONLY: when the last lap began (`slide_trail`, paced by [`SEARCH_LAP_MS`]); none yet, `None`.
    /// O1-FOOTPRINT-REVIEWED: one time, RAM only
    lap_ms: Option<u64>,
    /// ⭐ A-F339 v4 ZEC — CACHE-ONLY: by row, what this node's own view of it read of the naming (`read_names`). RAM only: a restart
    /// reads each view again from its start.
    /// O1-FOOTPRINT-REVIEWED: one entry a recorded row this node holds the view of (at most `VAULT_KEYS_ALIVE_MAX`), each naming
    /// rows the chain still records
    name_reads: BTreeMap<u64, NameRead>,
    /// ⭐ A-F351 — the deposits minted to a key that can mint no more whose release the chain still owes (`node_files::SweptDeposits`,
    /// beside the book; [`Self::keep_closed`])
    /// O1-FOOTPRINT-REVIEWED: one id a deposit of a closed key until its release is applied
    swept: crate::node_files::SweptDeposits,
    /// ⭐ A-F359 v4 — the rebalance parts this vault gives or takes ([`PartState`])
    parts: PartState,
}

impl Default for ZecPayoutLane {
    fn default() -> Self {
        Self::new()
    }
}

impl ZecPayoutLane {
    #[must_use]
    pub fn new() -> Self {
        let book = crate::keystore::read_key_file(&book_path()).ok().and_then(|b| crate::chain_object::decode_exact(&b)).unwrap_or_default();
        let floor = crate::node_files::SettleFloor::open(&book_path());
        let handover_costs = crate::keystore::read_key_file(&handover_costs_path()).ok().and_then(|b| crate::chain_object::decode_exact(&b)).unwrap_or_default();
        let tags = crate::node_files::BurnTags::open(&book_path());
        let payers = crate::node_files::PayerRows::open(&book_path());
        let swept = crate::node_files::SweptDeposits::open(&book_path());
        ZecPayoutLane {
            #[cfg(all(test, feature = "pins-harness"))]
            final_sale: None,
            book, slots: BTreeMap::new(), nonces: BTreeMap::new(), readings: BTreeMap::new(), last_poll_ms: 0, floor, tags, handover_costs, dests: BTreeMap::new(), payers, archive_at: 0, archive_walks: BTreeMap::new(), passed: BTreeMap::new(), lap_ms: None, name_reads: BTreeMap::new(), swept, seen: None, parts: PartState::open() }
    }

    /// ⭐ A-F339 — the keys this node's own book's payments are searched under, newest first: the live ones (`views`), and a retired
    /// one while the book owes a leg burned before this node saw it retired (`node_files::PayerRows`, beside the book).
    /// CACHE-ONLY: where this node's own search looks; the reading of the vault is the live keys' alone.
    fn search_keys(&mut self, node: &Node, views: &[LiveKey], now_ms: u64) -> Vec<LiveKey> {
        let live: Vec<(u64, [u8; 32], [u8; 32])> = views.iter().map(|v| (v.since_tick, v.ak, v.seed)).collect();
        let owed: Vec<([u8; 32], u64)> = self.book.obligations.iter().map(|(nf, o)| (*nf, o.burn_height)).collect();
        // ⭐ A-F339 v4 ZEC: every retired row named (`accounted`), so the trail is capped as SOL's (`node_files::PayerRows::refresh`)
        let keys = self.payers.refresh(&book_path(), &live, node.tip_height(), &owed, true);
        // ⭐ A-F339 v2: while a released leg's payment is unfound, one step back through the hand-overs into the keys searched (a key
        // it learns is searched from the next pass); ⭐ A-F339 v3: then the trail slides
        let unfound = self.unfound(node);
        let floor = if unfound.is_empty() { u64::MAX } else { self.payers.walk_floor() };
        self.walk_archives(node, &keys, floor, node.tip_height());
        self.slide_trail(&keys, &unfound, floor, now_ms);
        keys.into_iter().map(|(since_tick, ak, seed)| LiveKey { ak, seed, since_tick }).collect()
    }

    /// ⭐ A-F339 v2 — the legs the chain released (not dormant) whose payment this node follows no txid of yet.
    /// CACHE-ONLY: a read of this node's own book and chain state.
    /// O1-INFINITY-REVIEWED: the book's own legs
    fn unfound(&self, node: &Node) -> Vec<[u8; 32]> {
        let tip = node.tip_height();
        self.book
            .obligations
            .iter()
            .filter(|(nf, o)| o.burn_height <= tip && !node.peg().release_pending(nf) && !self.tags.dormant(node, nf) && self.floor.followed(nf).is_none())
            .map(|(nf, _)| *nf)
            .collect()
    }

    /// ⭐ A-F339 v2 — ONE STEP OF THE WALK BACK THROUGH HAND-OVERS: the hand-over memos one searched key's view received above the
    /// height its last step read to (zec-light's `vault_received_tagged` by the memo's first byte), the keys `keys` (start tick, key,
    /// view seed) taking turns. Only a key that started after `floor` is read (no hand-over into an older one comes from a key that
    /// could pay a leg the book owes). A memo of the hand-over shape from a giving key to this one (`handover_memo`), ten deep, whose
    /// archive opens under this key's view seed for a row that started at `floor` or later and is not searched already, is held
    /// pending, then settled every pass ([`Self::held_archives`]). With `floor` at `u64::MAX` (nothing unfound) no key is read.
    /// Either way what is kept is for the keys `keys` names only. `true` when a key was learned.
    /// CACHE-ONLY: where this node's own search looks; it moves no chain state.
    /// O1-INFINITY-REVIEWED: one key a step; each note read once ten deep (the last ten blocks' again until then)
    fn walk_archives(&mut self, node: &Node, keys: &[(u64, [u8; 32], [u8; 32])], floor: u64, tip: u64) -> bool {
        self.archive_walks.retain(|ak, _| keys.iter().any(|(_, a, _)| a == ak));
        let rows: Vec<&(u64, [u8; 32], [u8; 32])> = keys.iter().filter(|(since, ..)| *since > floor).collect();
        // ⭐ A-F339 v3: the newest key not read whole first (the walk goes back one key at a time); once all are, each in turn
        let unread = rows.iter().position(|(_, a, _)| !self.archive_walks.get(a).is_some_and(KeyWalk::whole));
        if let Some((since, ak, seed)) = rows.get(unread.unwrap_or(self.archive_at % rows.len().max(1))).copied() {
            self.archive_at = self.archive_at.wrapping_add(usize::from(unread.is_none()));
            let w = self.archive_walks.entry(*ak).or_default();
            let key = LiveKey { ak: *ak, seed: *seed, since_tick: *since };
            let asked = serde_json::json!({ "memo_prefix_hex": "ff", "above_height": w.read_to });
            let answer = view_of(&key, "vault_received_tagged", asked);
            w.scanned_whole = answer.as_ref().and_then(|a| Some(a["scanned_height"].as_u64()? >= a["tip"].as_u64()?)).unwrap_or(false);
            if let Some((found, scanned)) = answer.and_then(|a| Some((a["found"].as_array()?.clone(), a["scanned_height"].as_u64()?))) {
                let deep = scanned.saturating_sub(crate::zec_watch::CONFIRMATIONS);
                for f in &found {
                    let (Some(txid), Some(memo), Some(h)) = (f["txid"].as_str().and_then(unhex32), f["memo_hex"].as_str().and_then(unhex), f["mined_height"].as_u64()) else { continue };
                    let fresh = |started: u64| h <= deep && started >= floor && !keys.iter().any(|(s, ..)| *s == started);
                    // ⭐ A-F339 v4 ZEC: this key's own change naming a row (`named_in`) is its own word, kept with no booking
                    if f["change"].as_bool() == Some(true) {
                        if let Some(a) = named_in(&memo, ak, seed).filter(|(_, _, started)| *started >= floor && h <= deep) {
                            w.own.insert(txid);
                            w.pending.insert(txid, a);
                        }
                    } else if let Some(a) = archived_in(&memo, ak, seed).filter(|(_, _, started)| fresh(*started)) {
                        w.pending.insert(txid, a);
                    }
                }
                w.read_to = w.read_to.max(deep);
            }
        }
        self.held_archives(node, tip)
    }

    /// ⭐ A-F339 v2 — EVERY PASS, WALKING OR NOT: each pending archive ([`Self::walk_archives`]) is kept from `tip`
    /// (`PayerRows::adopt`) once the chain booked its transaction as the vault's hand-over (`Node::reserve_cost_booked`: its
    /// custodians judged it on their own views; a memo's giving key alone is anyone's word), and dropped once the chain no longer
    /// records the row it names, unbooked: a row's retire waits for the booking of its hand-overs (A-F334, `handover_rows`), so it is
    /// no hand-over of the vault. An entry held while nothing was unfound still settles when its row retires or its booking lands.
    /// `true` when a key was learned.
    /// CACHE-ONLY: where this node's own search looks; it moves no chain state.
    /// O1-INFINITY-REVIEWED: the pending archives, each naming a row the chain still records (forming one takes the receiving key's
    /// view seed and a Zcash fee)
    fn held_archives(&mut self, node: &Node, tip: u64) -> bool {
        let (vault, ledger) = (node.vault_here(), node.ledger_here(crate::peg::ZEC_PEG_ASSET_ID));
        let mut learned = false;
        for w in self.archive_walks.values_mut() {
            let own = &mut w.own;
            w.pending.retain(|txid, (giver, s, started)| {
                if own.contains(txid) || node.reserve_cost_booked(ledger, txid) {
                    // ⭐ A-F339 v4 ZEC (Codex's review of 591d0ae1c, as SOL's): a kept row a walk learns again needs no pin
                    if self.payers.trail().contains(&(*started, *giver)) {
                        self.payers.pin(&book_path(), *started, false);
                    }
                    if self.payers.trail_full() && self.payers.walks_back(self.book.obligations.keys()) && !self.payers.holds(*started, giver) {
                        return true; // ⭐ A-F339 v3: the trail is full; kept once a key is passed on
                    }
                    learned |= self.payers.adopt(&book_path(), *started, *giver, *s, tip);
                    own.remove(txid);
                    return false;
                }
                let kept = node.peg().vault_keys(vault).iter().any(|k| k.since_tick == *started);
                if !kept {
                    own.remove(txid);
                }
                kept
            });
        }
        learned
    }

    /// ⭐ A-F339 v4 ZEC (the SOL lane's walk of each replaced row, `SolPayoutLane::walk_idle`) — EVERY POLL, WHAT THE VIEW OF EACH
    /// ROW THIS NODE HOLDS READS OF THE NAMING, ten deep, from where its last poll stopped: the ff-tagged notes it received
    /// (zec-light `vault_received_tagged` by the first byte), each its own change carrying a naming (`named_in`: its own spend, so its
    /// own word, judged by its signers, `judged_naming`) or a hand-over into it carrying an archive that opens under its view seed
    /// (`archived_in`: it carries a name; the row named once the chain books the hand-over, as `held_archives` learns it); and,
    /// until it paid out, its own sends (`vault_sends`), any that is no hand-over of its own into a recorded row being a payout. Then
    /// each replaced row read whole is pinned in the record while it paid out (or carries a name) and is named by no row's
    /// reading (`node_files::PayerRows::pin`), as SOL's.
    /// CACHE-ONLY: a reading of this node's own views; it decides only what this custodian signs (a retire, `accounted`) and
    /// proposes (a naming, `naming_due`).
    /// O1-INFINITY-REVIEWED: the rows this node holds the view of (at most `VAULT_KEYS_ALIVE_MAX`), each note read once ten deep, a
    /// row's own sends only until the first that is no hand-over, at most `SENDS_MAX` a poll
    fn read_names(&mut self, node: &Node, views: &[LiveKey]) {
        let (vault, ledger) = (node.vault_here(), node.ledger_here(crate::peg::ZEC_PEG_ASSET_ID));
        let rows: Vec<(u64, [u8; 32])> = node.peg().vault_keys(vault).iter().filter_map(|r| Some((r.since_tick, node.peg().vault_coin_key(vault, r.since_tick, crate::peg::COIN_ZEC_ASSET_ID)?))).collect();
        self.name_reads.retain(|since, _| views.iter().any(|v| v.since_tick == *since));
        for v in views {
            let r = self.name_reads.entry(v.since_tick).or_default();
            r.whole = false;
            let Some(a) = view_of(v, "vault_received_tagged", serde_json::json!({ "memo_prefix_hex": "ff", "above_height": r.read_to })) else { continue };
            let (Some(found), Some(scanned), Some(tip)) = (a["found"].as_array(), a["scanned_height"].as_u64(), a["tip"].as_u64()) else { continue };
            // ten deep as the lane settles and books (`scanned - h + 1 >= CONFIRMATIONS`)
            let deep = (scanned + 1).saturating_sub(crate::zec_watch::CONFIRMATIONS);
            for f in found {
                let (Some(txid), Some(memo), Some(h)) = (f["txid"].as_str().and_then(unhex32), f["memo_hex"].as_str().and_then(unhex), f["mined_height"].as_u64()) else { continue };
                if h > deep {
                    continue;
                }
                if f["change"].as_bool() == Some(true) {
                    if let Some((ak, seed, since)) = named_in(&memo, &v.ak, &v.seed) {
                        r.names.insert((since, ak, seed));
                    }
                } else if let Some((giver, seed, since)) = archived_in(&memo, &v.ak, &v.seed) {
                    r.paid = true;
                    r.unbooked.insert(txid, (since, giver, seed));
                }
            }
            r.read_to = r.read_to.max(deep);
            let mut sent_whole = true;
            if !r.paid {
                let s = view_of(v, "vault_sends", serde_json::json!({ "above_height": r.sends_to, "after_txid_hex": r.sends_after, "sends_max": SENDS_MAX }));
                let read = s.as_ref().and_then(|s| {
                    Some((s["found"].as_array()?, s["scanned_height"].as_u64()?, s["read_to"].as_u64()?, s["read_to_txid_hex"].as_str().map(str::to_string)))
                });
                sent_whole = read.as_ref().is_some_and(|(_, scanned, read_to, next)| next.is_none() && read_to >= scanned && *scanned >= tip);
                if let Some((found, scanned, read_to, next)) = read {
                    let deep = (scanned + 1).saturating_sub(crate::zec_watch::CONFIRMATIONS);
                    let handover = |m: Option<&str>| m.is_some_and(|m| rows.iter().any(|(t, x)| *t != v.since_tick && is_handover_memo(m, &v.ak, x)));
                    r.paid |= found.iter().any(|f| f["mined_height"].as_u64().is_some_and(|h| h <= deep) && !handover(f["memo_hex"].as_str()));
                    (r.sends_to, r.sends_after) = sends_cursor((r.sends_to, r.sends_after.take()), read_to, next, deep);
                }
            }
            let names = &mut r.names;
            r.unbooked.retain(|txid, n| {
                if node.reserve_cost_booked(ledger, txid) {
                    names.insert(*n);
                    return false;
                }
                rows.iter().any(|(t, _)| *t == n.0)
            });
            r.names.retain(|(since, ak, _)| rows.contains(&(*since, *ak)));
            r.whole = scanned >= tip && sent_whole;
        }
        // ⭐ A-F339 v4 ZEC (Codex's review of 21eddd54b, as SOL's): a replaced row this poll read whole, paid out and named by no row's
        // reading is pinned; once named it is unpinned
        let replaced: Vec<(u64, bool)> = views
            .iter()
            .filter(|v| node.peg().vault_keys(vault).iter().any(|r| r.since_tick == v.since_tick && r.replaced_tick.is_some()))
            .filter_map(|v| self.name_reads.get(&v.since_tick).filter(|n| n.whole).map(|n| (v.since_tick, n.paid && !self.named(v.since_tick, &v.ak, Some(&v.seed)))))
            .collect();
        for (since, unnamed) in replaced {
            self.payers.pin(&book_path(), since, unnamed);
        }
    }

    /// ⭐ A-F339 v4 ZEC — whether some other row's reading names the row that started at `since` with key `ak` (and view seed `seed`
    /// when this node holds it): where a walk from that row learns it again.
    /// CACHE-ONLY: a reading of this node's own views.
    fn named(&self, since: u64, ak: &[u8; 32], seed: Option<&[u8; 32]>) -> bool {
        self.name_reads.iter().filter(|(v, _)| **v != since).any(|(_, r)| r.names.iter().any(|(s, k, sd)| *s == since && k == ak && seed.is_none_or(|x| x == sd)))
    }

    /// ⭐ A-F339 v4 ZEC (SOL's `replaced_empty`) — THE REPLACED ROWS THIS NODE ACCOUNTS FOR: with the row's own view, read whole and
    /// named or never paid out (nor carrying a name); without it (a custodian new to the vault since), named, or nothing was ever minted
    /// against the vault's Zcash (then no row ever paid out): such a custodian cannot tell whether the row paid, so it waits for the
    /// naming (`naming_due` names any row not named). Only such a row may read handed over (`replaced_clear`).
    /// CACHE-ONLY: decides only what this custodian signs (a retire).
    fn accounted(&self, node: &Node, views: &[LiveKey]) -> BTreeSet<u64> {
        let vault = node.vault_here();
        let moved = [crate::peg::ZEC_PEG_ASSET_ID, crate::peg::COIN_ZEC_ASSET_ID].iter().any(|a| node.peg().vault_ledger_moved(vault, *a));
        node.peg()
            .vault_keys(vault)
            .iter()
            .filter(|r| r.replaced_tick.is_some())
            .filter_map(|r| {
                let ak = node.peg().vault_coin_key(vault, r.since_tick, crate::peg::COIN_ZEC_ASSET_ID)?;
                let ok = match views.iter().find(|v| v.since_tick == r.since_tick) {
                    Some(v) => self.name_reads.get(&r.since_tick).is_some_and(|n| n.whole && (!n.paid || self.named(r.since_tick, &ak, Some(&v.seed)))),
                    None => !moved || self.named(r.since_tick, &ak, None),
                };
                ok.then_some(r.since_tick)
            })
            .collect()
    }

    /// ⭐ A-F339 v4 ZEC (SOL's `naming_due`) — THE NAMING A PAYOUT OF ROW `k` CARRIES ON ITS CHANGE: of the oldest replaced row this
    /// node's own view of it read whole and no row's reading names ([`Self::named`]), with the archive of it this node forms under
    /// `k`'s view seed ([`naming_memo`]). Paid out or not: a custodian without that row's view cannot tell, and signs its retire only
    /// once it is named (`accounted`). `None` when there is none, or nothing was ever minted against the vault's Zcash.
    /// CACHE-ONLY: decides only what this node proposes.
    fn naming_due(&self, node: &Node, k: &Keys) -> Option<String> {
        let vault = node.vault_here();
        if ![crate::peg::ZEC_PEG_ASSET_ID, crate::peg::COIN_ZEC_ASSET_ID].iter().any(|a| node.peg().vault_ledger_moved(vault, *a)) {
            return None;
        }
        let mut views = view_keys(node, k.coin);
        views.reverse();
        views.iter().filter(|v| v.since_tick != k.since_tick && node.peg().vault_keys(vault).iter().any(|r| r.since_tick == v.since_tick && r.replaced_tick.is_some())).find_map(|v| {
            self.name_reads.get(&v.since_tick).filter(|n| n.whole)?;
            (!self.named(v.since_tick, &v.ak, Some(&v.seed))).then(|| naming_memo(&v.ak, &k.ak, &crate::node_files::row_archive(&k.seed, &v.ak, &v.seed, v.since_tick)))
        })
    }

    /// A-F319 v13: this node's views follow every key it searches, each from its own key's start, on a quiet chain too (`zec_watch`);
    /// a key no longer searched is no longer swept. ⭐ A-F339: the keys searched are the live ones and a retired one while a leg burned
    /// before its retirement is owed ([`Self::search_keys`]). Then this node's own book is settled from its own views.
    /// CACHE-ONLY: a released leg stays owed until this node's own view shows its payment; it decides only its own issuance hold.
    fn sweep_and_settle(&mut self, node: &mut Node, coin: u32, views: &[LiveKey], now_ms: u64) {
        let search = self.search_keys(node, views, now_ms);
        for v in &search {
            crate::zec_watch::adopt_vault(&v.ak, &v.seed, v.since_tick);
        }
        crate::zec_watch::retain_vaults(&search.iter().map(|v| v.ak).collect::<Vec<_>>());
        self.settle(node, coin, &search, now_ms);
        self.witness();
    }

    /// ⭐ A-F354 — what this lane's settlement floor may stand on (`node_files::SettleFloor::watch`), read by the runtime after the
    /// payout lane took in the tick's burns and before it ticks this lane: whether nothing of ZEC was ever minted on this node's
    /// chain, the node's gap count and ZEC's minted mark.
    /// CACHE-ONLY: this node's own record; it decides only its own issuance hold.
    pub fn watch_floor(&mut self, node: &Node) {
        let coin = crate::peg::COIN_ZEC_ASSET_ID;
        self.floor.watch(&book_path(), node.coin_untouched(coin), node.payout_gaps(), node.coin_minted_mark(coin));
    }

    /// ⭐ A-F341 v16 (Codex review of 1253e4617, REVIEW 75a86fb22a5c018f: recovery without a new payout or hand-over) — A WITNESS
    /// THIS NODE PAYS FOR ITSELF, while its settlement floor is unknown and no round it sent is in flight (that round recovers it,
    /// `settle`): one payment of [`WITNESS_ZAT`] from this node's own Zcash wallet (zec-light's own wallet, made from
    /// `node_files::witness_seed` beside the book; the operator funds it, and it pays the fee) to its own address, so the
    /// [`WITNESS_ZAT`] comes back and only the fee is spent. Its Orchard randomness is drawn in this run, so it is a transaction first
    /// made in this run, mined after every payment the lost record covered. The vault is untouched, so every reserve reading is
    /// exactly as it was. Mined and [`crate::zec_watch::CONFIRMATIONS`] deep in that wallet's own view (the custodians' servers the
    /// vault's views read) it makes the floor known (`SettleFloor::witnessed`, durable before it lifts the hold). One in flight;
    /// sent again once the wallet scanned [`WITNESS_LAPSE`] blocks past the height it was sent at without it. A wallet short of
    /// the payment and its fee is named so and stays held; a zec-light that does not know `tx` answers nothing, and it stays held.
    /// (A-F354: after a gap it does not wait for a round in flight, whose landing no longer counts.)
    fn witness(&mut self) {
        if !self.floor.wants_witness() || (self.floor.own_payout_counts() && self.slots.values().any(|s| s.sent.is_some())) {
            return;
        }
        let Some(seed) = crate::node_files::witness_seed(&book_path()) else { return };
        let wallet = serde_json::json!({ "seed_hex": hex(&seed), "servers": crate::zec_watch::servers() });
        if view_call("init", wallet.clone()).is_none() {
            // a fixed line: zec-light unreachable, or its store holding another seed's wallet (refused, never funded or sent from)
            eprintln!("[zec-payout] ⛔ its settlement record lost, zec-light did not open this node's own witness wallet (unreachable, or its store holds another seed's wallet): the hold stays");
            return;
        }
        let Some(tip) = view_call("sync", wallet.clone()).and_then(|s| s["tip"].as_u64()) else { return };
        if let Some(w) = self.floor.witness_in_flight() {
            let Some(t) = view_call("tx", serde_json::json!({ "txid": w.id })) else { return };
            let sent = u64::from_le_bytes(w.lapse[..8].try_into().unwrap_or_default());
            match (t["mined_height"].as_u64(), t["scanned_height"].as_u64()) {
                (Some(m), Some(s)) if s >= m && s - m + 1 >= crate::zec_watch::CONFIRMATIONS => self.floor.witnessed(m, &book_path()), // CACHE-ONLY: this node's own settlement record, written beside its book
                (None, Some(s)) if s >= sent.saturating_add(WITNESS_LAPSE) => self.floor.witness_lapsed(),
                // unmined and still able to land: the same bytes handed over again (a stop before the first hand-over, or servers
                // that dropped it); it pays nothing more
                (None, _) => {
                    let _taken = view_call("rebroadcast", serde_json::json!({ "txid": w.id, "servers": crate::zec_watch::servers() }));
                }
                _ => {}
            }
            return;
        }
        let need = WITNESS_ZAT.saturating_add(GRACE_ACTIONS.saturating_mul(MARGINAL_ZAT));
        let held = view_call("balance", serde_json::json!({})).and_then(|b| b["spendable_zat"].as_u64());
        let Some(to) = view_call("address", serde_json::json!({})).and_then(|a| a["address"].as_str().map(str::to_string)) else { return };
        if held.is_none_or(|h| h < need) {
            eprintln!("[zec-payout] ⛔ its settlement record lost, this node's own Zcash wallet {to} holds {held:?} zatoshis and a witness needs {need}: fund it, or the hold waits for this node's next payout");
            return;
        }
        let mut pay = wallet;
        pay["to"] = serde_json::json!(to);
        pay["zat"] = serde_json::json!(WITNESS_ZAT);
        // ⭐ Codex REVIEWS 56ff110f796c7060, 01d2dec7dc2bfdaa: built and stored without a broadcast (zec-light's `prepare`), kept
        // beside the book, and only then handed over, so a restart follows it and no fee is ever paid twice; one that could not be
        // kept is never handed over (it expires unbroadcast)
        pay["prepare"] = serde_json::json!(true);
        let Some(done) = view_call("send", pay) else { return };
        let Some([txid]) = done["txids"].as_array().map(Vec::as_slice) else { return };
        let Some(txid) = txid.as_str() else { return };
        let mut lapse = [0u8; 32];
        lapse[..8].copy_from_slice(&tip.to_le_bytes());
        if !self.floor.witness_sent(crate::node_files::Witness { id: txid.to_string(), lapse }, &book_path()) {
            eprintln!("[zec-payout] ⛔ its settlement record lost, the witness could not be kept beside the book, so it was not handed over (it expires on its own): the hold stays");
            return;
        }
        match view_call("rebroadcast", serde_json::json!({ "txid": txid, "servers": crate::zec_watch::servers() })) {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line; the payment is this node's own wallet's, to itself, shielded
            Some(_) => eprintln!("[zec-payout] its settlement record lost, this node sent a witness of its own source (its own fee; the vault untouched)"),
            None => eprintln!("[zec-payout] the witness is kept, and no custodian's server took it yet: it is handed over again at the next poll"),
        }
    }

    /// ⭐ A-F351 — A ZCASH DEPOSIT LEAVES THE CHAIN'S TWO BOOKS ONCE ITS KEY CAN MINT NO MORE. A Zcash deposit is a note of the vault's
    /// own key (no sweep step) that any payout or hand-over may spend, and the view counts every note an address received, spent or
    /// not, so no spend marks one done. But the mint door takes only an address of a key the chain holds mintable
    /// (`Node::zec_reserve_address_is_vaults_own` over `Node::vault_keys_mintable`: the current key, or a replaced one inside its
    /// window), so once a replaced key's window has closed none of its addresses can mint again, whatever the books hold. Then every
    /// deposit minted to that key ([`minted_deposits`] of the notes its own view received) is kept beside the book
    /// ([`crate::node_files::SweptDeposits`]) and named in this custodian's release each poll until the chain applies it
    /// (`Node::queue_deposit_swept`), the key's retirement notwithstanding. Answers the closed keys whose deposits this custodian
    /// could not keep whole yet (a view that did not answer, a list that left a note's address out, a write refused): their retire is
    /// held, so every custodian that signs a key's retire has kept its deposits first; the next whole view finishes the keeping.
    /// CACHE-ONLY: which releases THIS custodian signs and which retire it holds; the chain moves only by the objects blocks carry.
    fn keep_closed(&mut self, node: &mut Node, coin: u32, views: &[LiveKey]) -> BTreeSet<u64> {
        let mut held = BTreeSet::new();
        if let Some(open) = node.vault_keys_mintable(node.vault_here()).map(|rows| rows.iter().map(|r| r.since_tick).collect::<BTreeSet<u64>>()) {
            for v in views.iter().filter(|v| !open.contains(&v.since_tick)) {
                let kept = view_of(v, "vault_received", serde_json::json!({ "addresses": true }))
                    .and_then(|r| r["notes"].as_array().map(|n| minted_deposits(node, n)))
                    .is_some_and(|(ids, whole)| ids.into_iter().fold(whole, |all, d| self.swept.note(&book_path(), d) && all));
                if !kept {
                    held.insert(v.since_tick);
                }
            }
        }
        let ledger = node.ledger_here(coin);
        self.swept.retain_owed(&book_path(), |d| node.queue_deposit_swept(ledger, d));
        held
    }

    /// ⭐ A-F334/A-F336 — the hand-over address of the giving key `old_ak` (row `old_since`) on the current key: this node's own
    /// derivation when it keeps the current row, else the one address the current row's members attest (`attested`).
    fn handover_to(&self, node: &Node, cur: &Dest, old_since: u64, old_ak: &[u8; 32]) -> Option<String> {
        match cur.seed {
            Some(seed) => handover_address(&cur.ak, &seed, cur.since_tick, old_ak),
            None => self.attested(node, cur, old_since),
        }
    }

    /// ⭐ A-F336 — CACHE-ONLY: the hand-over address of row `old_since` on the current key that members of the current row holding at
    /// least its threshold of slots attest (each member's latest note counts once), or `None`: fewer, or two addresses each so attested.
    fn attested(&self, node: &Node, cur: &Dest, old_since: u64) -> Option<String> {
        let row = node.peg().vault_keys(cur.vault).iter().find(|r| r.since_tick == cur.since_tick)?;
        let (slots, min) = crate::frost_lane::slots_of(row)?;
        threshold_address(&slots, min, self.dests.get(&(node.vault_here(), old_since, cur.since_tick))?)
    }

    /// ⭐ A-F359 v4 — CACHE-ONLY: where this vault's Zcash part is paid ([`threshold_address`] of the attestations held, [`PartNote`]): the
    /// address members of the receiving row holding at least its threshold of slots attest, the row being the key the receiving vault
    /// consented to while it is that vault's current key ([`part_dest_live`]). `None` otherwise.
    fn part_to(&self, node: &Node, from: u32) -> Option<String> {
        let key = node.rebalance_send_key(from)?;
        part_dest_live(node, from, key.since_tick)?;
        let (slots, min) = crate::frost_lane::slots_of(&key)?;
        threshold_address(&slots, min, self.parts.dests.get(&(from, key.since_tick))?)
    }

    /// ⭐ A-F359 v4 — a part attestation from the mesh, kept when signed by a member of the receiving row while it is live on this node
    /// ([`part_dest_live`]): `true` when this node relays it (new here, or last relayed `DEST_RELAY_MS` ago).
    fn on_part_note(&mut self, bytes: &[u8], node: &Node, now_ms: u64) -> bool {
        self.parts.dests.retain(|(from, since), _| part_dest_live(node, *from, *since).is_some());
        let Some(n) = PartNote::decode(bytes) else { return false };
        let Some((into, to_ak, seed)) = part_dest_live(node, n.from, n.key_since) else { return false };
        let row = node.peg().vault_keys(into).iter().find(|r| r.since_tick == n.key_since);
        let member = row.and_then(crate::frost_lane::slots_of).is_some_and(|(slots, _)| slots.iter().any(|(m, _, _)| *m == n.member));
        if !member || crate::pqauth::pubkey_id(&n.pubkey) != n.member || !crate::pqauth::ml_dsa_verify(&n.statement(&to_ak, &seed), &n.pubkey, &n.sig) {
            return false;
        }
        let held = self.parts.dests.entry((n.from, n.key_since)).or_default();
        // CACHE-ONLY: the relay clock only paces this node's gossip of a note it holds
        let relay = held.get(&n.member).is_none_or(|(address, at)| *address != n.address || now_ms.saturating_sub(*at) >= DEST_RELAY_MS);
        if relay {
            held.insert(n.member, (n.address, now_ms));
        }
        relay
    }

    /// ⭐ A-F359 v4 — this node's part attestations, when it keeps its vault's current row `cur`: for each part at rest FOR its vault with
    /// a Zcash leg whose consented key is that row ([`part_dest_live`]), the address its own view of the row derives at the part's tag,
    /// signed by its validator key.
    /// O1-INFINITY-REVIEWED: the parts at rest (at most one a giving vault)
    fn part_notes(&self, node: &Node, cur: &Dest, signer: (&[u8], &[u8])) -> Vec<WireMsg> {
        let (Some(seed), Some(me)) = (cur.seed, node.custodian_id()) else { return Vec::new() };
        let incoming: Vec<u32> = node.peg().vault_parts_all().filter(|(_, p)| p.into == cur.vault && cur.vault == node.vault_here()).map(|(f, _)| f).collect();
        incoming
            .into_iter()
            .filter_map(|from| {
                let (_, to_ak, coin_seed) = part_dest_live(node, from, cur.since_tick)?;
                let address = crate::zec_watch::vault_address(&cur.ak, &seed, cur.since_tick, &rebalance_tag(&coin_seed))?;
                let mut n = PartNote { from, key_since: cur.since_tick, address, member: me, pubkey: signer.0.to_vec(), sig: Vec::new() };
                n.sig = crate::pqauth::ml_dsa_sign(&n.statement(&to_ak, &coin_seed), signer.1)?;
                Some(WireMsg::ZecDest(n.encode()))
            })
            .collect()
    }

    /// ⭐ A-F359 v4 — JUDGE A MOVE OF THIS VAULT'S ZCASH PART on this custodian's own chain and view: one output of exactly the part
    /// ([`part_zat`]) to the address the receiving row attests ([`Self::part_to`]) carrying the part's memo ([`part_memo`]), every other
    /// output the vault's own change with no memo (`judge_reading`, a payout's rule), a fee within ZIP 317's for its spends (two outputs
    /// fit its grace), and the txid and expiry height the view read from the PCZT, by which the round is followed and shown dead.
    /// Refused once this poll's look found a move of the part listed. `None` otherwise.
    fn judge_part_move(&self, r: &Round, node: &Node, view: &serde_json::Value, pczt_hex: &str) -> Option<Reading> {
        let here = node.vault_here();
        let (to, zat, seed) = (self.part_to(node, here)?, part_zat(node, here)?, node.rebalance_coin_seed(here, "ZEC")?);
        if self.parts.found.get(&r.leg).is_some_and(|f| !f.moves.is_empty()) {
            return None;
        }
        let ob = ZecObligation { release_zat: zat.checked_add(r.fee)?, redeem_to: to, burn_height: 0, pay_after: 0 };
        let rd = judge_reading(&ob, r.fee, view, pczt_hex, &part_memo(&seed), |_| false)?;
        let spends = u64::try_from(rd.spends.len()).ok()?;
        (r.fee > 0 && r.fee <= zip317_fee(spends) && rd.paid_by.as_ref().is_some_and(|(_, e)| *e > 0)).then_some(rd)
    }

    /// ⭐ A-F359 v4 / A-F360 — MAY THIS CUSTODIAN COMMIT TO ROUND `r` (its reading `rd`)? Any round but a move of its vault's part: yes. A
    /// part move: only in the first half of the cancel's wait (`Node::rebalance_move_open`), only on a whole look that found no move of
    /// the part, and only once the round's txid, expiry height and spending row are in the part rounds' file (written before the commit
    /// takes the lock), so a restart still shows every round it committed to dead before the lock goes ([`Self::release_dead_parts`]).
    fn may_commit(&mut self, node: &Node, r: &Round, rd: &Reading) -> bool {
        let id = r.id();
        if !self.parts.marked.contains(&id) {
            return true;
        }
        let here = node.vault_here();
        let (Some((txid, expiry)), Some(seed)) = (rd.paid_by.clone(), node.rebalance_coin_seed(here, "ZEC")) else { return false };
        if !node.rebalance_move_open(here) || self.parts.found.get(&r.leg).is_none_or(|f| !f.whole || !f.moves.is_empty()) {
            return false;
        }
        self.parts.rounds.entry(r.leg).or_insert_with(|| PartRecord { seed, rounds: BTreeMap::new() }).rounds.insert(id, (txid, expiry, r.since_tick));
        self.save_part_rounds()
    }

    /// The part rounds' file, rewritten whole. cons: none, f(fixed constants) and never f(history): it holds this vault's one part at
    /// rest and the parts whose rounds are not final yet (each leaves within 40 + 10 Zcash blocks of its last round's build), at most one
    /// round a proposer slot each, a round ~140 B (id 32 + txid 64 + two u64): a few KB at most, never growing with the chain.
    fn save_part_rounds(&self) -> bool {
        let written = postcard::to_allocvec(&self.parts.rounds).map_err(|e| e.to_string()).and_then(|b| crate::keystore::write_key_file(&part_rounds_path(), &b).map_err(|e| e.to_string()));
        if let Err(e) = &written {
            eprintln!("[zec-payout] ⛔ the rebalance part's rounds were not written: {e}");
        }
        written.is_ok()
    }

    /// ⭐ A-F359 v4 — THE PROPOSER'S MOVE OF ITS VAULT'S ZCASH PART, from the current key `k`: while a fresh signature may still be given
    /// (`Node::rebalance_move_open`), this custodian holds no lock of the part (none of its rounds can still mine), a whole look found
    /// no move of it, and the receiving row attests one address: the PCZT paying exactly the part there with the part's memo, the
    /// vault's change back to it, built and proven by this node's own view and sealed to every member of the vault.
    fn propose_part(&self, node: &Node, k: &Keys) -> Option<Round> {
        let here = node.vault_here();
        let leg = rebalance_leg_id(node, here)?;
        if k.vault != here || !node.rebalance_move_open(here) || self.book.locks.contains_key(&leg) || self.parts.found.get(&leg).is_none_or(|f| !f.whole || !f.moves.is_empty()) {
            return None;
        }
        let (to, zat, seed) = (self.part_to(node, here)?, part_zat(node, here)?, node.rebalance_coin_seed(here, "ZEC")?);
        let args = serde_json::json!({ "to": to, "zat": zat, "ak_hex": hex(&k.ak), "vault_seed_hex": hex(&k.seed), "memo_hex": part_memo(&seed) });
        let built = view_call("vault_pczt", args)?;
        let (fee, pczt) = (built["fee_zat"].as_u64()?, built["pczt_hex"].as_str().and_then(unhex)?);
        let sealed: Vec<([u8; 32], Vec<u8>)> = node.custodian_eks_of_vault(k.vault).into_iter().filter_map(|(m, ek)| Some((m, crate::frost_lane::seal_to(&ek, &pczt)?))).collect();
        Some(Round { vault: k.vault, since_tick: k.since_tick, coin: k.coin, leg, fee, pczt_digest: *blake3::hash(&pczt).as_bytes(), sealed, commits: Vec::new(), shares: Vec::new() })
    }

    /// ⭐ A-F359 v4 — THE POLL'S PART WORK, from this node's own chain and views (`views`, the vault's live keys):
    ///   • the look under each part's memo ([`Self::look_for_part_moves`]), each move ten deep kept as its fee's evidence;
    ///   • a part move's slot dropped once its transaction is ten deep or dead ([`round_final`]); it releases nothing and pays no leg;
    ///   • the parts for this vault that arrived ([`Self::check_part_arrivals`]);
    ///   • the rounds and locks no move can need any more let go ([`Self::release_dead_parts`]).
    /// A move ten deep lowers the vault's notes as a payout does, so it raises the settlement floor as a payout does: one this node
    /// built in this run with `settled` and `settled_own`, one its look found with `settled` (`node_files::SettleFloor`).
    /// CACHE-ONLY: this custodian's own view of Zcash; it decides only what THIS custodian signs and asks the chain to book.
    fn poll_parts(&mut self, node: &Node, views: &[LiveKey]) {
        self.look_for_part_moves(node, views);
        let here = node.vault_here();
        let ledger = node.ledger_here(crate::peg::ZEC_PEG_ASSET_ID);
        for h in self.parts.found.values().flat_map(|f| f.moves.values().filter_map(|(_, _, at)| *at)).collect::<Vec<_>>() {
            self.floor.settled(h); // CACHE-ONLY: this node's own view shows a move of a part mined at `h`, ten deep
        }
        let new: Vec<PartCost> = self
            .parts
            .found
            .values()
            .flat_map(|f| f.moves.iter().filter_map(move |(txid, (ak, fee, at))| Some(PartCost { vault: here, ak: *ak, seed: f.seed, txid: *txid, fee: fee.filter(|_| at.is_some())? })))
            .filter(|e| !self.handover_costs.contains_key(&e.txid) && !node.reserve_cost_booked(ledger, &e.txid))
            .collect();
        for e in &new {
            self.handover_costs.insert(e.txid, e.encode());
        }
        if !new.is_empty() {
            self.save_handover_costs();
            // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line — custody's own move between its own vaults; no user, amount or address
            eprintln!("[zec-payout] ⭐ a rebalance part's move is ten blocks deep on Zcash: its fee goes to the chain to book");
        }
        let parts: Vec<[u8; 32]> = self.slots.keys().filter(|id| self.parts.marked.contains(*id)).copied().collect();
        for id in parts {
            let Some(s) = self.slots.get(&id) else { continue };
            let followed = self.followed(&id, s).map(str::to_string);
            let expiry = self.readings.get(&id).and_then(|rd| rd.paid_by.as_ref()).map_or(0, |(_, e)| *e);
            let Some(fin) = followed.and_then(|t| round_final(views, &t, expiry, s.round.since_tick)) else { continue };
            if let Some(h) = fin {
                self.floor.settled(h); // CACHE-ONLY: this node's own issuance-hold floor
                self.floor.settled_own(h, &book_path()); // CACHE-ONLY: this node's own settlement record, written beside its book
            }
            self.nonces.retain(|(rid, _, _), _| *rid != id);
            self.readings.remove(&id);
            self.slots.remove(&id);
            self.parts.marked.remove(&id);
        }
        self.check_part_arrivals(node, views);
        self.release_dead_parts(node, views);
    }

    /// ⭐ A-F359 v4 — THE LOOK UNDER EACH PART'S MEMO in every live key's view (zec-light `vault_tagged`: the vault's own mined sends whose
    /// output carries exactly that memo), for this vault's part at rest and every part with rounds recorded here: each move listed, the
    /// fee its own bytes show (`vault_moved`, once its store holds it whole) and whether it is ten deep ([`judge_part_fee`]); whole when
    /// every view answered, scanned to its tip. Only the vault's key sends from its notes, and every signer judged the memo first (a
    /// payout's carries its leg's tag, a hand-over's its pair's head), so a send listed under a part's memo is a move of that part.
    /// O1-INFINITY-REVIEWED: this vault's one part at rest and the parts with rounds still recorded, times the vault's live keys
    fn look_for_part_moves(&mut self, node: &Node, views: &[LiveKey]) {
        let here = node.vault_here();
        let zec = crate::peg::ZEC_PEG_ASSET_ID;
        let open = node.peg().vault_part(here).filter(|p| p.legs.iter().any(|l| l.asset == zec)).and(rebalance_leg_id(node, here).zip(node.rebalance_coin_seed(here, "ZEC")));
        let parts: BTreeMap<[u8; 32], [u8; 32]> = self.parts.rounds.iter().map(|(leg, rec)| (*leg, rec.seed)).chain(open).collect();
        self.parts.found.clear();
        for (leg, seed) in parts {
            let mut f = PartFound { seed, whole: true, moves: BTreeMap::new() };
            for v in views {
                let scanned = view_of(v, "vault_tx", serde_json::json!({ "txid": "00".repeat(32) })).is_some_and(|a| a["scanned_height"].as_u64().zip(a["tip"].as_u64()).is_some_and(|(s, t)| s >= t));
                let Some(listed) = view_of(v, "vault_tagged", serde_json::json!({ "memo_hex": part_memo(&seed) })) else {
                    f.whole = false;
                    continue;
                };
                f.whole &= scanned;
                for txid in listed["found"].as_array().into_iter().flatten().filter_map(|m| m["txid"].as_str().and_then(unhex32)) {
                    let moved = view_of(v, "vault_moved", serde_json::json!({ "txid": hex(&txid) }));
                    let fee = moved.as_ref().and_then(|m| m["fee_zat"].as_u64());
                    let deep = moved.as_ref().zip(fee).filter(|(m, fee)| judge_part_fee(&PartCost { vault: here, ak: v.ak, seed, txid, fee: *fee }, m).is_some());
                    f.moves.insert(txid, (v.ak, fee, deep.and_then(|(m, _)| m["mined_height"].as_u64())));
                }
            }
            self.parts.found.insert(leg, f);
        }
    }

    /// ⭐ A-F359 v4 — THE POLL'S LOOK FOR THE ZCASH PARTS FOR THIS CUSTODIAN'S VAULT: for each slot naming its vault with a Zcash leg, in
    /// its own view of the key its vault consented to (`Node::rebalance_consented_key`), a transaction its view received a note in under
    /// the part's memo (zec-light `vault_received_tagged`) holding exactly the part, at the part's address on that key (its own
    /// derivation at the part's tag), ten deep ([`part_received`]). A part's address is never published on Zcash (the move is
    /// shielded), only attested to the giving vault's members. `true` when one arrived.
    /// CACHE-ONLY: this custodian's own view of Zcash; it decides only what THIS custodian signs (the take).
    /// O1-INFINITY-REVIEWED: the slots naming this vault (at most one a giving vault)
    fn check_part_arrivals(&mut self, node: &Node, views: &[LiveKey]) -> bool {
        let here = node.vault_here();
        let zec = crate::peg::ZEC_PEG_ASSET_ID;
        let incoming: Vec<u32> = node.peg().vault_parts_all().filter(|(_, p)| node.custodian_id().is_some() && p.into == here && p.legs.iter().any(|l| l.asset == zec)).map(|(f, _)| f).collect();
        let mut arrived = false;
        for from in incoming {
            let (Some(leg), Some(seed), Some(zat), Some(key)) = (rebalance_leg_id(node, from), node.rebalance_coin_seed(from, "ZEC"), part_zat(node, from), node.rebalance_consented_key(from)) else { continue };
            let Some(v) = views.iter().find(|v| v.since_tick == key.since_tick).filter(|_| !self.parts.seen.contains(&leg)) else { continue };
            let memo = part_memo(&seed);
            let Some(at) = view_of(v, "vault_address", serde_json::json!({ "tag_hex": hex(&rebalance_tag(&seed)) })) else { continue };
            let Some(diversifier) = at["diversifier_hex"].as_str().map(str::to_string) else { continue };
            let Some(listed) = view_of(v, "vault_received_tagged", serde_json::json!({ "memo_hex": memo })) else { continue };
            let came = listed["found"].as_array().into_iter().flatten().filter_map(|m| m["txid"].as_str().and_then(unhex32)).any(|txid| {
                view_of(v, "vault_moved", serde_json::json!({ "txid": hex(&txid) })).is_some_and(|moved| part_received(&moved, &diversifier, zat, &memo))
            });
            if came {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line — custody's own move between its own vaults; no user, amount or address
                eprintln!("[zec-payout] a rebalance's Zcash part arrived at this vault");
                self.parts.seen.insert(leg);
                arrived = true;
            }
        }
        arrived
    }

    /// ⭐ A-F359 v4 — A PART'S ROUNDS AND LOCK, LET GO ONLY ONCE NO MOVE OF THE PART CAN CHANGE ANYTHING: every round this custodian
    /// committed to (the part rounds' file) is final in the live views ([`round_final`]: ten deep, or unmined that far past its expiry),
    /// and a whole look under the part's memo lists no move still burying (each one ten deep has its fee's evidence kept by then). While
    /// the part is still this vault's at rest, a move mined (by a recorded round or listed) keeps the lock for good: its holder never
    /// signs the cancel (`Node::own_rebalance_sigs`), and the take closes the slot. Otherwise, all dead, the lock goes: this custodian may
    /// commit to the part's next round, or, the wait over, sign its cancel. A lock whose slot closed goes at once (no round of the part
    /// can be proposed, nor a cancel signed); its rounds stay recorded until final. `true` when something was let go.
    /// SAFE-FALLBACK: a round whose spending row has no live view here is never final here; that row is held from its retire
    /// meanwhile (`Self::part_rows`).
    fn release_dead_parts(&mut self, node: &Node, views: &[LiveKey]) -> bool {
        let here = node.vault_here();
        let open = rebalance_leg_id(node, here).filter(|_| node.peg().vault_part(here).is_some());
        let held: BTreeSet<[u8; 32]> = node.peg().vault_parts_all().filter_map(|(from, _)| rebalance_leg_id(node, from)).collect();
        let mut changed = false;
        for leg in self.parts.rounds.keys().filter(|l| !held.contains(*l)).copied().collect::<Vec<_>>() {
            changed |= self.book.locks.remove(&leg).is_some();
        }
        let legs: Vec<[u8; 32]> = self.parts.rounds.keys().copied().collect();
        for leg in legs {
            let Some(rec) = self.parts.rounds.get(&leg) else { continue };
            let finals: Option<Vec<Option<u64>>> = rec.rounds.values().map(|(txid, expiry, row)| round_final(views, txid, *expiry, *row)).collect();
            let (Some(finals), Some(f)) = (finals, self.parts.found.get(&leg).filter(|f| f.whole)) else { continue };
            let mined = finals.iter().any(Option::is_some) || !f.moves.is_empty();
            if (Some(leg) == open && mined) || f.moves.values().any(|(_, _, at)| at.is_none()) {
                continue;
            }
            let rec = self.parts.rounds.remove(&leg);
            if !self.save_part_rounds() {
                self.parts.rounds.extend(rec.map(|r| (leg, r))); // not written: the lock stays, the rounds with it
                return changed;
            }
            self.book.locks.remove(&leg);
            changed = true;
            // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line — custody's own move between its own vaults; no user, amount or address
            eprintln!("[zec-payout] no move of a rebalance's Zcash part can change anything any more: this custodian's rounds of it are let go");
        }
        self.parts.seen.retain(|leg| held.contains(leg));
        self.parts.marked.retain(|id| self.slots.contains_key(id));
        if changed {
            self.save();
        }
        changed
    }

    /// ⭐ A-F359 v4 — the key rows a part round recorded here spends from: none retires on this custodian's word while one of its rounds
    /// may still mine (its view is what shows the round final).
    fn part_rows(&self) -> BTreeSet<u64> {
        self.parts.rounds.values().flat_map(|r| r.rounds.values().map(|(_, _, row)| *row)).collect()
    }

    /// ⭐ A-F359 v4 — the part moves whose fee left the vault's notes and the chain has not booked, by txid: every part move's evidence
    /// held (this node's, or another custodian's it judged true) and every move this poll's look found mined, each once. Their fees are
    /// `vault_short`'s in-flight term beside the hand-overs'.
    fn parts_unbooked(&self, node: &Node) -> BTreeMap<[u8; 32], u64> {
        let ledger = node.ledger_here(crate::peg::ZEC_PEG_ASSET_ID);
        let held = self.handover_costs.values().filter_map(|e| PartCost::decode(e)).map(|e| (e.txid, e.fee));
        let found = self.parts.found.values().flat_map(|f| f.moves.iter().filter_map(|(txid, (_, fee, _))| Some((*txid, (*fee)?))));
        held.chain(found).filter(|(txid, _)| !node.reserve_cost_booked(ledger, txid)).collect()
    }

    /// ⭐ A-F359 v4 — Has THIS custodian's own lane committed to a Zcash move of vault `from`'s part? Its lock under the part's lock id,
    /// kept until no move of it can change anything ([`Self::release_dead_parts`]) or its slot closes: a custodian signs a part's move
    /// or its cancel, never both (`Node::own_rebalance_sigs`).
    #[must_use]
    pub fn rebalance_signed(&self, node: &Node, from: u32) -> bool {
        rebalance_leg_id(node, from).is_some_and(|id| self.book.locks.contains_key(&id))
    }

    /// ⭐ A-F359 v4 — Did THIS custodian's own view show vault `from`'s Zcash part arrive at its vault? ([`Self::check_part_arrivals`])
    #[must_use]
    pub fn rebalance_arrived(&self, node: &Node, from: u32) -> bool {
        rebalance_leg_id(node, from).is_some_and(|id| self.parts.seen.contains(&id))
    }

    /// ⭐ A-F336 — CACHE-ONLY: only attestations that stay live here are kept ([`dest_live`]).
    /// O1-INFINITY-REVIEWED: the live rows only (a replaced row retires once handed over; a merge ends with its retiring vault)
    fn keep_live_dests(&mut self, node: &Node) {
        self.dests.retain(|(vault, old, new), _| dest_live(node, *vault, *old, *new));
    }

    /// ⭐ A-F336 — an attestation from the mesh, kept when it is signed by a member of the receiving row for a giving row, both as
    /// [`dest_live`] reads them on this node's chain: `true` when this node relays it (new here, or last relayed `DEST_RELAY_MS` ago).
    pub fn on_dest(&mut self, bytes: &[u8], node: &Node, now_ms: u64) -> bool {
        if bytes.starts_with(PART_NOTE_TAG) {
            return self.on_part_note(bytes, node, now_ms); // a part's attestation rides the same message
        }
        let coin = crate::peg::COIN_ZEC_ASSET_ID;
        self.keep_live_dests(node);
        let Some(n) = DestNote::decode(bytes) else { return false };
        let to = node.vault_coins_to(n.vault);
        let Some(cur) = node.peg().vault_key_current(to) else { return false };
        let member = crate::frost_lane::slots_of(cur).is_some_and(|(slots, _)| slots.iter().any(|(m, _, _)| *m == n.member));
        let (Some(old_ak), Some(new_ak)) = (node.peg().vault_coin_key(n.vault, n.old_since, coin), node.peg().vault_coin_key(to, n.new_since, coin)) else {
            return false;
        };
        if !dest_live(node, n.vault, n.old_since, n.new_since) || !member || crate::pqauth::pubkey_id(&n.pubkey) != n.member {
            return false;
        }
        if !crate::pqauth::ml_dsa_verify(&n.statement(&old_ak, &new_ak), &n.pubkey, &n.sig) {
            return false;
        }
        let held = self.dests.entry((n.vault, n.old_since, n.new_since)).or_default();
        // CACHE-ONLY: the relay clock only paces this node's gossip of a note it holds
        let relay = held.get(&n.member).is_none_or(|(address, at)| *address != n.address || now_ms.saturating_sub(*at) >= DEST_RELAY_MS);
        if relay {
            held.insert(n.member, (n.address, now_ms));
        }
        relay
    }

    /// ⭐ A-F336 — this node's attestations, when it keeps the current row: for each replaced row of its vault, the hand-over address
    /// its own view of the current key derives, signed by its validator key.
    fn dest_notes(&mut self, node: &Node, cur: &Dest, signer: (&[u8], &[u8])) -> Vec<WireMsg> {
        self.keep_live_dests(node);
        let (Some(seed), Some(me)) = (cur.seed, node.custodian_id()) else { return Vec::new() };
        let mut out = Vec::new();
        for (vault, old_since) in giving_into(node, cur) {
            let Some(old_ak) = node.peg().vault_coin_key(vault, old_since, cur.coin) else { continue };
            let Some(address) = handover_address(&cur.ak, &seed, cur.since_tick, &old_ak) else { continue };
            let mut n = DestNote { vault, old_since, new_since: cur.since_tick, address, member: me, pubkey: signer.0.to_vec(), sig: Vec::new() };
            let Some(sig) = crate::pqauth::ml_dsa_sign(&n.statement(&old_ak, &cur.ak), signer.1) else { continue };
            n.sig = sig;
            out.push(WireMsg::ZecDest(n.encode()));
        }
        out
    }

    /// Whether it is this node's turn among `members` this proposer slot.
    fn my_turn(node: &Node, members: &[[u8; 32]]) -> bool {
        let Some(me) = node.custodian_id() else { return false };
        // CACHE-ONLY: who proposes first only orders the work (any member sends a slot later); the spend itself is judged on chain
        !members.is_empty() && members[(node.payout_final_time_ms() / crate::btc_payout::PROPOSER_SLOT_MS) as usize % members.len()] == me
    }

    /// ⭐ A-F336 — whether a round on row `since_tick` is this node's to propose and send first: a payout (the current row) the
    /// current set's turn (`am_proposer`), a replaced row's hand-over its own members' turn (they alone see and sign its notes).
    fn proposes(node: &Node, vault: u32, since_tick: u64, cur: &Dest) -> bool {
        if (vault, since_tick) == (cur.vault, cur.since_tick) {
            return Self::am_proposer(node);
        }
        let row = node.peg().vault_keys(vault).iter().find(|r| r.since_tick == since_tick);
        let members: Vec<[u8; 32]> = row.and_then(crate::frost_lane::slots_of).map(|(s, _)| s.iter().map(|(m, _, _)| *m).collect()).unwrap_or_default();
        Self::my_turn(node, &members)
    }

    fn save_handover_costs(&self) {
        if let Ok(bytes) = postcard::to_allocvec(&self.handover_costs) {
            if let Err(e) = crate::keystore::write_key_file(&handover_costs_path(), &bytes) {
                eprintln!("[zec-payout] ⛔ the hand-over fees awaiting booking were not written: {e}");
            }
        }
    }

    /// ⭐ R7, COINS FIRST (A-F358) — what this custodian's LATEST poll of its own views showed its vault holding, in zatoshis: every
    /// live key's notes ([`combined_balance`]), counted only when every view had scanned to the tip it knows. What the merge lane reads
    /// before this custodian accepts ledgers into its vault. `None` when the latest poll did not read it whole: an older figure is
    /// never offered. CACHE-ONLY: this node's own view of Zcash; it decides only what THIS custodian signs.
    #[must_use]
    pub fn coins_seen(&self) -> Option<u128> {
        self.seen.filter(|(at, _)| *at == self.last_poll_ms).map(|(_, s)| s)
    }

    /// ⭐ A-F334 — the hand-over fees this node asks the chain to book (`node_runtime::reserve_cost_tick` judges and signs each): its
    /// own evidence, less every one the chain has booked (dropped here for good).
    pub fn cost_evidence(&mut self, node: &Node) -> Vec<Vec<u8>> {
        let ledger = node.ledger_here(crate::peg::ZEC_PEG_ASSET_ID);
        let before = self.handover_costs.len();
        self.handover_costs.retain(|txid, _| !node.reserve_cost_booked(ledger, txid));
        if self.handover_costs.len() != before {
            self.save_handover_costs();
        }
        self.handover_costs.values().cloned().collect()
    }

    /// ⭐ A-F334 — CACHE-ONLY: a hand-over another custodian asked the chain to book, judged true on this node's own view of the
    /// receiving key (`Self::judge_cost`): its fee counts toward this node's solvency reading from here, as its own would, until booked.
    pub fn hold_cost_evidence(&mut self, evidence: &[u8]) {
        let Some((_, txid, _)) = cost_of(evidence) else { return };
        if !self.handover_costs.contains_key(&txid) {
            self.handover_costs.insert(txid, evidence.to_vec());
            self.save_handover_costs();
        }
    }

    /// ⭐ A-F334 v2 (Codex REVIEW 3133a7bef1d18b33) — THE HAND-OVERS THIS NODE'S OWN VIEWS SHOW, from chain state alone: no round
    /// and no RAM, so a restart, a store made again from its key's birth, or a custodian that never signed reads the same. For each
    /// live key `to` of the vault and each older live key `from`, every MINED transaction in which `to`'s view received a note
    /// carrying the pair's memo (zec-light's `vault_received_tagged`), with its fee as its own bytes show it (`vault_moved`, at most ZIP
    /// 317's for its actions): `(evidence, ten deep)`, ten deep when `judge_handover_cost` bears it out (deep within the scan, the
    /// note at the pair's hand-over address with its memo). One the chain has booked is skipped: read once, booked once. One whose
    /// bytes this store does not hold yet is not listed (its fee unknown, the reading holds until its view completes it).
    fn handovers_seen(&self, node: &Node, views: &[LiveKey]) -> Vec<(HandoverCost, bool)> {
        let ledger = node.ledger_here(crate::peg::ZEC_PEG_ASSET_ID);
        let (vault, coin) = (node.vault_here(), crate::peg::COIN_ZEC_ASSET_ID);
        // the giving key from the CHAIN's rows, never this node's views: a custodian that joined with a later key holds no view of an
        // older one, yet reads every hand-over its own view of the receiving key was paid
        let rows: Vec<(u64, [u8; 32])> = node.peg().vault_keys(vault).iter().filter_map(|r| Some((r.since_tick, node.peg().vault_coin_key(vault, r.since_tick, coin)?))).collect();
        let mut seen = Vec::new();
        // O1-INFINITY-REVIEWED: pairs of the vault's LIVE keys (a key leaves at its retire, never while a hand-over of its own is
        // unbooked: `handover_rows`), and per pair the hand-overs not yet booked (each moves up to SPENDS_MAX notes worth a fee; a
        // booked one costs one spent-set lookup)
        for to in views {
            for (_, from_ak) in rows.iter().filter(|(since, _)| *since < to.since_tick) {
                let leg = handover_leg(from_ak, &to.ak);
                let Some(found) = view_of(to, "vault_received_tagged", serde_json::json!({ "memo_prefix_hex": hex(&handover_memo_head(from_ak, &to.ak)) })) else { continue };
                let Some(at) = view_of(to, "vault_address", serde_json::json!({ "tag_hex": hex(&leg) })) else { continue };
                let Some(diversifier) = at["diversifier_hex"].as_str() else { continue };
                for f in found["found"].as_array().into_iter().flatten() {
                    let Some(txid) = f["txid"].as_str().and_then(unhex32) else { continue };
                    if node.reserve_cost_booked(ledger, &txid) {
                        continue;
                    }
                    let Some(moved) = view_of(to, "vault_moved", serde_json::json!({ "txid": hex(&txid) })) else { continue };
                    let Some(fee) = moved["fee_zat"].as_u64().filter(|f| *f > 0 && moved["actions"].as_u64().is_some_and(|a| *f <= zip317_fee(a))) else { continue };
                    let e = HandoverCost { vault, old_ak: *from_ak, new_since: to.since_tick, new_ak: to.ak, txid, fee };
                    if judge_handover_paid(&e, &moved, diversifier).is_none() {
                        continue; // the memo without the hand-over's address: a stranger's note, never in flight
                    }
                    let deep = judge_handover_cost(&e, &moved, diversifier).is_some();
                    seen.push((e, deep));
                }
            }
        }
        seen.extend(merge_handovers_seen(node, views));
        seen
    }

    /// ⭐ A-F334 v2 — CACHE-ONLY: each hand-over `seen` ten deep becomes this node's evidence (the sibling file), for the chain to
    /// book (`Class::ReserveCost`, judged by every custodian on its own view of the receiving key).
    fn keep_handovers(&mut self, seen: &[(HandoverCost, bool)]) {
        let new: Vec<&HandoverCost> = seen.iter().filter(|(e, deep)| *deep && !self.handover_costs.contains_key(&e.txid)).map(|(e, _)| e).collect();
        for e in &new {
            self.handover_costs.insert(e.txid, e.encode());
        }
        if !new.is_empty() {
            self.save_handover_costs();
            eprintln!("[zec-payout] ⭐ a replaced key's hand-over is ten blocks deep on Zcash: its fee goes to the chain to book");
        }
    }

    /// ⭐ A-F334 v2 — THE ONE LIST of hand-overs whose fee the vault's notes no longer show and the chain has not taken out of the
    /// reserve yet, by txid: `(fee, the key row that received it)`. Every evidence this node holds (its own, or another custodian's
    /// it judged true) and every hand-over its own views show mined (`seen`), each once; one the chain has booked is never in it.
    /// Its fees are `vault_short`'s in-flight term; its rows are not handed over yet (`replaced_clear`).
    fn handovers_unbooked(&self, node: &Node, seen: &[(HandoverCost, bool)]) -> BTreeMap<[u8; 32], HandoverCost> {
        let ledger = node.ledger_here(crate::peg::ZEC_PEG_ASSET_ID);
        let mut unbooked = BTreeMap::new();
        for e in self.handover_costs.values().filter_map(|e| HandoverCost::decode(e)).chain(seen.iter().map(|(e, _)| e.clone())) {
            if !node.reserve_cost_booked(ledger, &e.txid) {
                unbooked.entry(e.txid).or_insert(e);
            }
        }
        unbooked
    }

    /// ⭐ A-F334 — JUDGE A HAND-OVER'S FEE on this custodian's own view of the receiving key (`judge_handover_cost`), booked on Zcash's
    /// USDm ledger (the ledger the reserve-cost door keeps a floor for, `PegLedger::reserve_cost_floor`: the coins that back both of
    /// Zcash's ledgers paid it, and the two reserves' sum is what the vault holds), for `Node::own_reserve_cost_sig`. `None` for
    /// evidence of another kind, of another vault, of a receiving key the chain no longer records or this node holds no view of, that
    /// its view does not bear out, or a fee that ledger's reserve cannot carry (`Node::reserve_cost_header`: it stays in flight).
    /// ⛔ A-F356 v3 — WHETHER THIS MEMBER MAY SIGN HAND-OVER `r` (custody's own move) on its fee ([`Node::custody_move_funded`]),
    /// counting every hand-over held whose fee the chain has not booked and every other hand-over round in flight (one in both
    /// counts twice: the reading only errs toward not signing).
    fn custody_move_funded(&self, r: &Round, node: &Node) -> bool {
        let ledger = node.ledger_here(crate::peg::ZEC_PEG_ASSET_ID);
        // every custody move's evidence held (a hand-over's, a part move's) and every other custody round in flight
        let seen = self.handover_costs.values().filter_map(|e| cost_of(e)).filter(|(_, txid, _)| !node.reserve_cost_booked(ledger, txid));
        let id = r.id();
        let signed = self.slots.iter().filter(|(k, s)| **k != id && (s.handover.is_some() || self.parts.marked.contains(*k))).map(|(_, s)| s.round.fee);
        node.custody_move_funded(crate::peg::ZEC_PEG_ASSET_ID, seen.map(|(_, _, fee)| fee).chain(signed).fold(0u64, u64::saturating_add), r.fee)
    }

    pub fn judge_cost(&self, evidence: &[u8], node: &Node) -> Option<(u32, u64, [u8; 32])> {
        let (vault, txid, _) = cost_of(evidence)?;
        if vault != node.vault_here() || node.reserve_cost_booked(node.ledger_here(crate::peg::ZEC_PEG_ASSET_ID), &txid) {
            return None; // ⭐ A-F334 v2: booked once; evidence still gossiped after is neither signed nor held again
        }
        // a hand-over's on the receiving key's view; ⭐ A-F359 v4 a part move's on the paying key's (`part_fee`)
        let fee = match HandoverCost::decode(evidence) {
            Some(e) => receiving_fee(node, &e).or_else(|| merge_fee(node, &e))?,
            None => part_fee(node, &PartCost::decode(evidence)?)?,
        };
        node.reserve_cost_header(crate::peg::ZEC_PEG_ASSET_ID, fee, &txid)?;
        Some((crate::peg::ZEC_PEG_ASSET_ID, fee, txid))
    }

    fn save(&mut self) {
        // A-F319: the floor first; a book that dropped an obligation is never written without the floor that covers it
        if !self.floor.write_before_book(&book_path()) {
            eprintln!("[zec-payout] ⛔ the ZEC settlement floor was not written: the book stays as it was on disk");
            return;
        }
        // A-F340: the tags next (a leg written without its tag is only counted owed, never dormant)
        let obligations = &self.book.obligations;
        if !self.tags.write_before_book(&book_path(), |k| obligations.contains_key(k)) {
            eprintln!("[zec-payout] ⛔ the ZEC burn tags were not written: a leg booked now stays counted owed");
        }
        if let Ok(bytes) = postcard::to_allocvec(&self.book) {
            if let Err(e) = self.floor.write_book(&book_path(), &bytes) {
                eprintln!("[zec-payout] ⛔ the ZEC book was not written: {e}");
            }
        }
    }

    /// ⭐ A-F342 — OWED, the hand-over: the burn a signing round names (empty for bytes that are not one round), which the runtime
    /// checks this custodian's legs against before the round is judged (`btc_payout::PayoutLane::note_leg_wanted`), as it does a
    /// Monero round's. A hand-over round's leg names a key pair, never a burn the chain holds pending, so it is never asked for.
    #[must_use]
    pub fn legs_named(bytes: &[u8]) -> Vec<[u8; 32]> {
        Round::decode(bytes).map(|r| vec![r.leg]).unwrap_or_default()
    }

    /// ⭐ A-F342 — OWED, the hand-over: does this lane's book hold the obligation of the burn `nf`?
    #[must_use]
    pub fn holds_leg(&self, nf: &[u8; 32]) -> bool {
        self.book.obligations.contains_key(nf)
    }

    /// A burn owed in ZEC, handed across by the Bitcoin lane; `tag` is the set nullifier of the burn it pays (A-F340).
    #[allow(clippy::too_many_arguments)]
    pub fn book_obligation(&mut self, node: &Node, nf: [u8; 32], release_zat: u64, redeem_to: String, burn_height: u64, pay_after: u64, tag: [u8; 32]) {
        // CACHE-ONLY: owed by the chain and not paid by this custodian (`Node::payout_owed_here`): a block window read again after a
        // restart never books a burn whose payout this custodian watched confirm (A-F375)
        if release_zat == 0 || !node.payout_owed_here(&nf) || crate::zec_watch::key_of(&redeem_to).is_none() {
            return;
        }
        self.book.obligations.entry(nf).or_insert(ZecObligation { release_zat, redeem_to, burn_height, pay_after });
        self.note_beside_book(node, nf, tag);
        self.save();
        // DB-375: the nullifier is not logged
        eprintln!("[zec-payout] obligation booked ({release_zat} zatoshis, height {burn_height})");
    }

    /// What this node notes beside its book for a leg it books: its burn's set nullifier `tag` (`node_files::BurnTags`) and ⭐ A-F339
    /// v2 the vault's newest row now (`node_files::PayerRows::note_floor`): the key that pays it is that row's or a later one's.
    fn note_beside_book(&mut self, node: &Node, nf: [u8; 32], tag: [u8; 32]) {
        self.tags.note(nf, tag);
        self.payers.note_floor(&book_path(), nf, crate::node_files::newest_row(node));
    }

    /// Owed, from a final block, past its pay-after. ⭐ A-F375: owed by THIS custodian ([`Node::payout_owed_here`]): a burn whose
    /// release it queued is paid, until the chain folds it, through a restart too. The proposer and every co-signer read it.
    /// CACHE-ONLY: the chain's owed book less this custodian's own kept releases; it decides only this lane's proposal and signature.
    fn payable(&self, node: &Node, nf: &[u8; 32]) -> bool {
        self.book.obligations.get(nf).is_some_and(|ob| node.payout_owed_here(nf) && ob.burn_height <= node.payout_final_height() && ob.pay_after <= node.payout_final_time_ms())
    }

    fn am_proposer(node: &Node) -> bool {
        Self::my_turn(node, &node.custody_set_here())
    }

    /// Judge a round on this node's own book and its own view of the PCZT sealed to it: the reading it would sign, or `None`. `k` is
    /// the key the round spends from, `cur` the vault's current key: a round under the current key pays a leg of the book
    /// (`judge_reading`); ⭐ A-F334 one under a replaced key is that key's hand-over to the current one (`judge_handover`), its leg
    /// the pair's own (`handover_leg`) and its destination this node's own derivation on the current key.
    fn judge(&mut self, r: &Round, node: &Node, k: &Keys, cur: &Dest, kem: &(Vec<u8>, Vec<u8>)) -> Option<Reading> {
        let id = r.id();
        if let Some(rd) = self.readings.get(&id) {
            return Some(rd.clone());
        }
        if r.vault != k.vault || r.since_tick != k.since_tick || r.coin != k.coin {
            return None;
        }
        let handover = (k.vault, k.since_tick) != (cur.vault, cur.since_tick);
        // a round under the current key naming its vault's part's lock id moves that part (`judge_part_move`)
        let part = !handover && rebalance_leg_id(node, k.vault).filter(|_| k.vault == node.vault_here()) == Some(r.leg);
        if if handover { !gives(node, k.vault, k.since_tick, cur.vault, cur.since_tick) || r.leg != handover_leg(&k.ak, &cur.ak) } else { !part && !self.payable(node, &r.leg) } {
            return None;
        }
        if self.book.locks.get(&r.leg).is_some_and(|l| *l != id) {
            return None;
        }
        // a hand-over or a part move is custody's own move: signed only on a fee a ledger carries without its notes
        if (handover || part) && !self.custody_move_funded(r, node) {
            return None;
        }
        let me = node.custodian_id()?;
        let (_, sealed) = r.sealed.iter().find(|(m, _)| *m == me)?;
        let pczt = crate::frost_lane::open_sealed(&kem.1, sealed)?;
        if *blake3::hash(&pczt).as_bytes() != r.pczt_digest {
            return None; // the copy sealed to this member is not the PCZT the round names
        }
        let pczt_hex = hex(&pczt);
        let view = view_call("vault_inspect", serde_json::json!({ "pczt_hex": pczt_hex, "ak_hex": hex(&k.ak), "vault_seed_hex": hex(&k.seed) }))?;
        if handover {
            // A-F334: the destination and memo are this node's own derivations from the chain's two key records
            let rd = judge_handover(r.fee, &view, &pczt_hex, &self.handover_to(node, cur, k.since_tick, &k.ak)?, |m| signs_handover_memo(m, cur, &k))?;
            self.readings.insert(id, rd.clone());
            return Some(rd);
        }
        if part {
            let rd = self.judge_part_move(r, node, &view, &pczt_hex)?;
            self.parts.marked.insert(id);
            self.readings.insert(id, rd.clone());
            return Some(rd);
        }
        // CACHE-ONLY: the memo is this node's own derivation of the leg's tag; the reading decides only whether this member signs
        let rd = judge_reading(self.book.obligations.get(&r.leg)?, r.fee, &view, &pczt_hex, &payout_memo(&k.seed, &r.leg), |m| judged_naming(node, k, m))?;
        self.readings.insert(id, rd.clone());
        if let Some((txid, expiry)) = rd.paid_by.as_ref().filter(|(_, e)| *e > 0) {
            // A-F319 v12 — CACHE-ONLY: the leg's payment followed by this txid until its expiry, kept in the record so a restart
            // still follows it (no expiry: never kept, as a txid that can mine forever could never be let go)
            self.floor.follow(&[r.leg], &format!("{txid}@{expiry}"));
            if !self.floor.write_before_book(&book_path()) {
                eprintln!("[zec-payout] ⛔ the ZEC settlement record was not written: a restart would find this leg's payment by its memo");
            }
        }
        Some(rd)
    }

    fn signed_part(signer: (&[u8], &[u8]), id: &[u8; 32], kind: u8, member: [u8; 32], entries: Vec<(u16, Vec<(u32, Vec<u8>)>)>) -> Option<Part> {
        let mut p = Part { member, entries, pubkey: signer.0.to_vec(), sig: Vec::new() };
        p.sig = crate::pqauth::ml_dsa_sign(&Round::part_statement(id, kind, &p), signer.1)?;
        Some(p)
    }

    /// This node's commitments (one per slot per spend), then (once the signing set is fixed) its shares: `true` when the round grew.
    /// `k` is the key the round spends from (its packages sign), `cur` the vault's current key.
    fn contribute(&mut self, r: &mut Round, node: &Node, k: &Keys, cur: &Dest, kem: &(Vec<u8>, Vec<u8>), signer: (&[u8], &[u8])) -> bool {
        let Some(rd) = self.judge(r, node, k, cur, kem) else { return false };
        let Some(me) = node.custodian_id() else { return false };
        let id = r.id();
        let mut grew = false;
        // ⭐ A-F361: a round whose signing sets are whole takes no further commit (a lower slot's would replace a set already sharing)
        if !r.commits.iter().any(|p| p.member == me) && signing_sets(r, k.min, &rd).is_none() && self.may_commit(node, r, &rd) {
            let mut entries = Vec::new();
            for (slot, kp) in &k.mine {
                let mut per = Vec::new();
                for action in rd.spends.keys() {
                    let (n, c) = crate::frost_zec::sign_commit(kp);
                    let Ok(b) = c.serialize() else { continue };
                    self.nonces.insert((id, *slot, *action), n);
                    per.push((*action, b));
                }
                entries.push((*slot, per));
            }
            if let Some(p) = Self::signed_part(signer, &id, 1, me, entries) {
                r.commits.push(p);
                grew = true;
                self.book.locks.insert(r.leg, id);
                self.save();
            }
        }
        let Some(sets) = signing_sets(r, k.min, &rd) else { return grew };
        let mine_signs = sets.values().next().is_some_and(|set| set.keys().any(|sid| k.mine.keys().any(|s| crate::frost_zec::slot_id(*s) == Some(*sid))));
        if r.shares.iter().any(|p| p.member == me) || !mine_signs {
            return grew;
        }
        let mut entries = Vec::new();
        for (slot, kp) in &k.mine {
            let Some(sid) = crate::frost_zec::slot_id(*slot) else { continue };
            let mut per = Vec::new();
            for (action, alpha) in &rd.spends {
                let Some(set) = sets.get(action).filter(|s| s.contains_key(&sid)) else { continue };
                let Some(n) = self.nonces.remove(&(id, *slot, *action)) else { continue };
                let pkg = frost::SigningPackage::new(set.clone(), &rd.sighash);
                let Ok(share) = crate::frost_zec::sign_share(&pkg, &n, kp, alpha) else { continue };
                per.push((*action, share.serialize()));
            }
            if !per.is_empty() {
                entries.push((*slot, per));
            }
        }
        if let Some(p) = Self::signed_part(signer, &id, 2, me, entries) {
            r.shares.push(p);
            grew = true;
        }
        grew
    }

    /// The round from the mesh: every part's signature and slots checked against this node's chain, then this node's own parts
    /// added; `(relay it, messages to send)`. ⭐ A-F334: the parts are checked against the slots of the ROW THE ROUND SPENDS FROM (a
    /// hand-over's are the replaced key's members'), and this node takes part only holding that row's packages and the current key.
    pub fn on_round(&mut self, bytes: &[u8], node: &Node, lane: &crate::frost_lane::FrostLane, kem: Option<&(Vec<u8>, Vec<u8>)>, signer: Option<(&[u8], &[u8])>) -> (bool, Vec<WireMsg>) {
        let coin = crate::peg::COIN_ZEC_ASSET_ID;
        let Some(incoming) = Round::decode(bytes) else { return (false, Vec::new()) };
        // ⭐ A-F336: a round is its own row's members' to sign, whether or not this node keeps the current row
        let (Some(cur), Some(kem), Some(signer)) = (dest_of(node, lane, coin), kem, signer) else { return (false, Vec::new()) };
        let Some(k) = keys_at(node, lane, coin, incoming.since_tick) else { return (false, Vec::new()) };
        let Some(row) = node.peg().vault_keys(k.vault).iter().find(|r| r.since_tick == k.since_tick) else { return (false, Vec::new()) };
        let Some((slots, _)) = crate::frost_lane::slots_of(row) else { return (false, Vec::new()) };
        let id = incoming.id();
        let part_ok = |p: &Part, kind: u8| {
            let Some(&(_, first, count)) = slots.iter().find(|(m, _, _)| *m == p.member) else { return false };
            crate::pqauth::pubkey_id(&p.pubkey) == p.member
                && p.entries.iter().all(|(s, _)| *s >= first && *s < first + count)
                && crate::pqauth::ml_dsa_verify(&Round::part_statement(&id, kind, p), &p.pubkey, &p.sig)
        };
        if !incoming.commits.iter().all(|p| part_ok(p, 1)) || !incoming.shares.iter().all(|p| part_ok(p, 2)) {
            return (false, Vec::new());
        }
        // ⭐ A-F337: a round this node does not judge payable now (settled, forged with no parts, or stale) never enters its slots:
        // it would hold this node's next round of its kind until it expires
        if !self.slots.contains_key(&id) && self.judge(&incoming, node, &k, &cur, kem).is_none() {
            return (false, Vec::new());
        }
        let handover = ((k.vault, k.since_tick) != (cur.vault, cur.since_tick)).then_some((k.ak, cur.since_tick, cur.ak));
        // CACHE-ONLY: the slot's age on this node's own clock decides only when this node itself may send the round
        let slot = self.slots.entry(id).or_insert(Slot { round: Round { commits: Vec::new(), shares: Vec::new(), ..incoming.clone() }, since_ms: node.payout_final_time_ms(), sent: None, handover });
        let before = (slot.round.commits.len(), slot.round.shares.len());
        for p in incoming.commits {
            if !slot.round.commits.iter().any(|q| q.member == p.member) {
                slot.round.commits.push(p);
            }
        }
        for p in incoming.shares {
            if !slot.round.shares.iter().any(|q| q.member == p.member) {
                slot.round.shares.push(p);
            }
        }
        let mut r = slot.round.clone();
        let grew = self.contribute(&mut r, node, &k, &cur, kem, signer) || (r.commits.len(), r.shares.len()) != before;
        if let Some(s) = self.slots.get_mut(&id) {
            s.round = r.clone();
        }
        (grew, if grew { vec![WireMsg::ZecRound(r.encode())] } else { Vec::new() })
    }

    /// The poll: settle what is ten deep, propose one payout on this node's turn, send what has every share.
    pub fn tick(&mut self, node: &mut Node, lane: &crate::frost_lane::FrostLane, kem: Option<&(Vec<u8>, Vec<u8>)>, signer: Option<(&[u8], &[u8])>, now_ms: u64) -> Vec<WireMsg> {
        let mut out = Vec::new();
        if now_ms.saturating_sub(self.last_poll_ms) < POLL_MS {
            return out;
        }
        self.last_poll_ms = now_ms;
        let coin = crate::peg::COIN_ZEC_ASSET_ID;
        // ⭐ A-F336: a node keeping packages of ANY live row runs the lane (a replaced row's members propose and sign its hand-over);
        // a payout is proposed and signed by the current row's members only
        let (Some(cur), Some(kem), Some(signer)) = (dest_of(node, lane, coin).filter(|_| keeps_a_row(node, lane, coin)), kem, signer) else {
            // A-F319 — CACHE-ONLY: no keys (no live row kept here, or no current key recorded), KEM key or signer: nothing observed, HELD
            node.set_coin_reserve_solvency_hold(coin, true);
            // A-F334 — CACHE-ONLY: nor any replaced key read: none may retire on this custodian's word
            node.set_replaced_coin_view(coin, BTreeMap::new());
            return out;
        };
        // A-F319 v13 / ⭐ A-F339: this node's views follow every key its own search needs (`Self::sweep_and_settle`)
        let views = view_keys(node, coin);
        self.sweep_and_settle(node, coin, &views, now_ms);
        self.poll_parts(node, &views);
        // A-F319 — CACHE-ONLY: this node's own observation of its vault's ZEC vs the reserve; it gates only this node's attestation
        // of NEW Zcash issuance (`peg::solvency_hold_of`), recomputed every poll from its own views, never a transition. Every live
        // key's view is read BY NAME: one not yet made answers nothing, one still rescanning answers a scan below the tip, and either
        // holds the reading (`combined_balance`, `vault_short`). ⭐ A-F334: a REPLACED key's view is also asked what is still to move
        // from it to the current key (`sweep_to`: its hand-over address there; zec-light's `sweep_zat` and `spending_count`)
        // ⭐ A-F334 v2 (Codex REVIEW 3133a7bef1d18b33) — CACHE-ONLY: the hand-overs this node's own views show, from chain state
        // alone (`handovers_seen`): each ten deep becomes this node's evidence for the chain to book, and each the chain has not
        // booked is in flight (its fee out of the notes, not yet out of the reserve), once, whatever this node signed, kept or lost
        let seen = self.handovers_seen(node, &views);
        self.keep_handovers(&seen);
        let unbooked = self.handovers_unbooked(node, &seen);
        // and each part move's fee the same way, once (`parts_unbooked`)
        let in_flight = unbooked.values().map(|e| e.fee).chain(self.parts_unbooked(node).into_values()).fold(0u64, u64::saturating_add);
        let mut moving = handover_rows(node, coin, &unbooked);
        moving.extend(self.part_rows());
        let answers: Vec<Option<serde_json::Value>> = views
            .iter()
            .map(|v| {
                let mut p = serde_json::json!({ "above_zat": MARGINAL_ZAT });
                if gives(node, node.vault_here(), v.since_tick, cur.vault, cur.since_tick) {
                    if let Some(to) = self.handover_to(node, &cur, v.since_tick, &v.ak) {
                        p["sweep_to"] = serde_json::json!(to);
                        p["notes_max"] = serde_json::json!(SPENDS_MAX);
                    }
                }
                view_of(v, "vault_balance", p)
            })
            .collect();
        // ⭐ A-F334 — CACHE-ONLY: each replaced key read handed over or not, by its own view when this node holds one, else by whether
        // the current key alone covers the books (`replaced_clear`); only a key read handed over lets this custodian sign its retire
        // (`Node::vault_key_retire_due`)
        let vault = node.vault_here();
        let replaced: Vec<u64> = node.peg().vault_keys(vault).iter().filter(|r| r.replaced_tick.is_some()).map(|r| r.since_tick).collect();
        let current = views.iter().zip(&answers).find(|(v, _)| (vault, v.since_tick) == (cur.vault, cur.since_tick)).and_then(|(_, a)| a.as_ref());
        let covered = current
            .and_then(|a| {
                let unpaid = self.unpaid_at(node, a["scanned_height"].as_u64()?, |t| tx_in(&views, t));
                vault_short(node, coin, Some(a), unpaid, self.floor.reading(), in_flight)
            })
            .is_some_and(|short| !short);
        // ⭐ A-F339 v4 ZEC — CACHE-ONLY: what each row's own view reads of the naming, the pins it sets, and the replaced keys it
        // accounts for (named where a walk can learn them again, or read as never paying out)
        self.read_names(node, &views);
        // and only a closed key whose minted deposits this custodian kept beside its book (`Self::keep_closed`)
        let held = self.keep_closed(node, coin, &views);
        let accounted: BTreeSet<u64> = self.accounted(node, &views).difference(&held).copied().collect();
        node.set_replaced_coin_view(coin, replaced_clear(vault, &replaced, &views, &answers, covered, &moving, &accounted));
        // the replaced keys with something to move and no hand-over of theirs on its way, the oldest first
        let to_move: Vec<u64> = views
            .iter()
            .zip(&answers)
            .rev()
            .filter(|(v, a)| gives(node, vault, v.since_tick, cur.vault, cur.since_tick) && a.as_ref().is_some_and(|a| a["sweep_zat"].as_u64().is_some_and(|z| z > 0) && a["spending_count"].as_u64() == Some(0)))
            .map(|(v, _)| v.since_tick)
            .collect();
        let balance = combined_balance(answers);
        self.seen = balance.as_ref().filter(|b| b["scanned_height"] == b["tip"]).and_then(|b| b["held_zat"].as_u64()).map(|h| (now_ms, u128::from(h)));
        let scanned = balance.as_ref().and_then(|b| b["scanned_height"].as_u64());
        let owed = scanned.and_then(|h| self.unpaid_at(node, h, |t| tx_in(&views, t)));
        report_solvency(node, coin, balance.as_ref(), owed, self.floor.reading(), in_flight);
        // one payout in flight (the current set's turn, signed by the current row), and beside it one replaced key's hand-over (A-F334;
        // ⭐ A-F336 its own row's members' turn, `propose_handover`): the two spend different keys' notes, so a hand-over never holds a
        // payout back
        let keys = keys_at(node, lane, coin, cur.since_tick).filter(|_| cur.vault == vault);
        let mut made = Vec::new();
        if let Some(k) = keys.as_ref().filter(|_| Self::am_proposer(node) && !self.slots.values().any(|s| s.handover.is_none())) {
            // a move of the vault's part first, while it may be signed (`propose_part`), else a payout
            let part = self.propose_part(node, k);
            if let Some(r) = &part {
                self.parts.marked.insert(r.id());
            }
            made.extend(part.or_else(|| self.propose(node, k)).map(|r| (r, None)));
        }
        if !self.slots.values().any(|s| s.handover.is_some()) {
            made.extend(self.propose_handover(node, lane, &cur, &to_move).map(|(r, old)| (r, Some(old))));
        }
        for (mut r, old) in made {
            let Some(from) = old.as_ref().or(keys.as_ref()) else { continue };
            self.contribute(&mut r, node, from, &cur, kem, signer);
            let id = r.id();
            let handover = old.as_ref().map(|o| (o.ak, cur.since_tick, cur.ak));
            self.slots.insert(id, Slot { round: r.clone(), since_ms: now_ms, sent: None, handover });
            out.push(WireMsg::ZecRound(r.encode()));
        }
        out.extend(self.dest_notes(node, &cur, signer));
        out.extend(self.part_notes(node, &cur, signer));
        let ids: Vec<[u8; 32]> = self.slots.keys().copied().collect();
        for id in ids {
            self.send_if_signed(&id, node, lane, &cur, keys.as_ref(), kem, now_ms);
            if let Some(s) = self.slots.get(&id) {
                if s.sent.is_none() {
                    out.push(WireMsg::ZecRound(s.round.encode()));
                }
            }
        }
        out
    }

    /// A-F319 — the txid of the payout a round makes, as this node knows it: the one it handed to Zcash, else the one its own view
    /// read from the PCZT it judged (`Reading::paid_by`, the same id whoever sends it); `None` when it knows neither.
    fn followed<'a>(&'a self, id: &[u8; 32], s: &'a Slot) -> Option<&'a str> {
        s.sent.as_deref().or_else(|| self.readings.get(id).and_then(|rd| rd.paid_by.as_ref()).map(|(t, _)| t.as_str()))
    }

    /// A-F319 — CACHE-ONLY: what the vault still owes at scanned height `scanned`, from this node's own view: the release of every
    /// booked burn whose payout (`tx`, zec-light's `vault_tx`) is not mined at or below `scanned`. A burn with no payout this node
    /// follows (sent by it, or judged by it with the txid its view read from the PCZT: [`Self::followed`]; none yet, or its round
    /// lost to a restart) is owed (a mined payout is then deducted twice until the chain releases it: held, never clear). `None`
    /// when a payout's reading does not answer.
    fn unpaid_at(&self, node: &Node, scanned: u64, tx: impl Fn(&str) -> Option<serde_json::Value>) -> Option<u128> {
        let mut owed: u128 = 0;
        for (nf, ob) in self.book.obligations.iter().filter(|(nf, _)| !self.tags.dormant(node, nf)) {
            let mut paid = false;
            let kept = self.floor.followed(nf).and_then(|f| f.split('@').next()); // A-F319 v12: the txid a restart still follows
            for txid in self.slots.iter().filter(|(_, s)| s.round.leg == *nf).filter_map(|(id, s)| self.followed(id, s)).chain(kept) {
                paid |= tx(txid)?["mined_height"].as_u64().is_some_and(|h| h <= scanned);
            }
            if !paid {
                owed = owed.checked_add(u128::from(ob.release_zat))?;
            }
        }
        Some(owed)
    }

    /// The proposer's round: the oldest payable leg, its PCZT built and proven by this node's own view, sealed to every member.
    fn propose(&self, node: &Node, k: &Keys) -> Option<Round> {
        let leg = *self.book.obligations.keys().find(|nf| !self.book.locks.contains_key(*nf) && self.payable(node, nf))?;
        let ob = self.book.obligations.get(&leg)?;
        // CACHE-ONLY: A-F319 v13: the payout carries its leg's tag in its memo, which every member checks before it signs
        let memo = payout_memo(&k.seed, &leg);
        // ⭐ A-F339 v4 ZEC: and its change (or a zero-value output to the vault, when the notes spent sum to the release) names the
        // oldest replaced row no row names yet (`naming_due`), checked by every member before it signs (`judged_naming`)
        // CACHE-ONLY: what this node proposes; each member judges the PCZT from its own chain state and views before it signs
        let naming = self.naming_due(node, k);
        let vault_args = |zat: u64| {
            let mut a = serde_json::json!({ "to": ob.redeem_to, "zat": zat, "ak_hex": hex(&k.ak), "vault_seed_hex": hex(&k.seed), "memo_hex": memo });
            if let Some(n) = &naming {
                a["change_memo_hex"] = serde_json::json!(n);
            }
            a
        };
        // the fee of this exact payout (ZIP 317), then the payout of release − fee
        let fee = view_call("vault_quote", vault_args(ob.release_zat))?["fee_zat"].as_u64()?;
        let built = view_call("vault_pczt", vault_args(ob.release_zat.checked_sub(fee)?))?;
        let pczt: Vec<u8> = (0..built["pczt_hex"].as_str()?.len()).step_by(2).map(|i| u8::from_str_radix(built["pczt_hex"].as_str()?.get(i..i + 2)?, 16).ok()).collect::<Option<_>>()?;
        let digest = *blake3::hash(&pczt).as_bytes();
        let sealed: Vec<([u8; 32], Vec<u8>)> =
            node.custodian_eks_of_vault(k.vault).into_iter().filter_map(|(m, ek)| Some((m, crate::frost_lane::seal_to(&ek, &pczt)?))).collect();
        Some(Round { vault: k.vault, since_tick: k.since_tick, coin: k.coin, leg, fee, pczt_digest: digest, sealed, commits: Vec::new(), shares: Vec::new() })
    }

    /// ⭐ A-F334 — THE PROPOSER'S HAND-OVER: the first replaced key of `to_move` (the oldest first; each with something worth moving
    /// and nothing of its own on the way) this node holds packages for, its notes worth moving built WHOLE into one output to the
    /// current key `cur`'s hand-over address with the pair's memo (zec-light's sweep, the same decider the retire gate reads),
    /// proven, sealed to every member of the GIVING key's row (its packages sign). The round names the giving key's row and the
    /// pair's leg. `None` when no such key is held here or nothing is worth moving.
    fn propose_handover(&self, node: &Node, lane: &crate::frost_lane::FrostLane, cur: &Dest, to_move: &[u64]) -> Option<(Round, Keys)> {
        for since in to_move {
            let Some(old) = keys_at(node, lane, cur.coin, *since) else { continue };
            // ⭐ A-F336: the giving row's own members propose its hand-over in turn (they alone see and sign its notes)
            if !Self::proposes(node, old.vault, old.since_tick, cur) {
                continue;
            }
            let Some(row) = node.peg().vault_keys(old.vault).iter().find(|r| r.since_tick == old.since_tick) else { continue };
            let Some((slots, _)) = crate::frost_lane::slots_of(row) else { continue };
            let members: Vec<[u8; 32]> = slots.iter().map(|(m, _, _)| *m).collect();
            let Some(to) = self.handover_to(node, cur, old.since_tick, &old.ak) else { continue };
            let args = serde_json::json!({
                "sweep": true, "to": to, "notes_max": SPENDS_MAX, "above_zat": MARGINAL_ZAT,
                "ak_hex": hex(&old.ak), "vault_seed_hex": hex(&old.seed), "memo_hex": handover_memo(&old.ak, &cur.ak, &handover_archive(cur, &old)),
            });
            let Some(built) = view_call("vault_pczt", args) else { continue };
            let (Some(fee), Some(pczt)) = (built["fee_zat"].as_u64(), built["pczt_hex"].as_str().and_then(unhex)) else { continue };
            let sealed: Vec<([u8; 32], Vec<u8>)> =
                node.validators().custodian_eks_of(&members).into_iter().filter_map(|(m, ek)| Some((m, crate::frost_lane::seal_to(&ek, &pczt)?))).collect();
            let leg = handover_leg(&old.ak, &cur.ak);
            let round = Round { vault: old.vault, since_tick: old.since_tick, coin: old.coin, leg, fee, pczt_digest: *blake3::hash(&pczt).as_bytes(), sealed, commits: Vec::new(), shares: Vec::new() };
            return Some((round, old));
        }
        None
    }

    /// Aggregate and send a round whose signing sets have every share: the proposer at once, any other member a slot later. `cur` is
    /// the vault's current key; ⭐ A-F334 the round's own row's packages aggregate (a hand-over's are the giving key's).
    fn send_if_signed(&mut self, id: &[u8; 32], node: &Node, lane: &crate::frost_lane::FrostLane, cur: &Dest, keys: Option<&Keys>, kem: &(Vec<u8>, Vec<u8>), now_ms: u64) {
        let Some(s) = self.slots.get(id) else { return };
        // ⭐ A-F336: the round's proposer sends first (a hand-over's, one of its own row's members), any other member a slot later
        let first = Self::proposes(node, s.round.vault, s.round.since_tick, cur);
        if s.sent.is_some() || (!first && now_ms.saturating_sub(s.since_ms) < crate::btc_payout::PROPOSER_SLOT_MS) {
            return;
        }
        let r = s.round.clone();
        // ⭐ A-F336: aggregated under the round's own row's packages, on a node that keeps them (`keys`: its current row's, if kept)
        let own = (r.vault, r.since_tick) == (cur.vault, cur.since_tick);
        let other = if own { None } else { keys_at(node, lane, cur.coin, r.since_tick) };
        let Some(k) = other.as_ref().or(keys.filter(|_| own)) else { return };
        let Some(rd) = self.judge(&r, node, k, cur, kem) else { return };
        let Some(sets) = signing_sets(&r, k.min, &rd) else { return };
        let mut sigs = Vec::new();
        for (action, alpha) in &rd.spends {
            let Some(set) = sets.get(action) else { return };
            let mut shares = BTreeMap::new();
            for p in &r.shares {
                for (slot, per) in &p.entries {
                    let Some(sid) = crate::frost_zec::slot_id(*slot).filter(|sid| set.contains_key(sid)) else { continue };
                    if let Some((_, b)) = per.iter().find(|(a, _)| a == action) {
                        if let Ok(sh) = frost::round2::SignatureShare::deserialize(b) {
                            shares.insert(sid, sh);
                        }
                    }
                }
            }
            if shares.len() != set.len() {
                return;
            }
            let pkg = frost::SigningPackage::new(set.clone(), &rd.sighash);
            let Ok(sig) = crate::frost_zec::aggregate(&pkg, &shares, &k.public, alpha) else {
                eprintln!("[zec-payout] ⛔ a spend's shares did not aggregate (a share is not its slot's): the round waits to age out");
                return;
            };
            sigs.push(serde_json::json!({ "index": action, "sig_hex": hex(&sig) }));
        }
        let done = view_call("vault_finish", serde_json::json!({ "pczt_hex": rd.pczt_hex, "sigs": sigs, "servers": crate::zec_watch::servers(), "ak_hex": hex(&k.ak), "vault_seed_hex": hex(&k.seed) }));
        match done.and_then(|d| d["txid"].as_str().map(str::to_string)) {
            Some(txid) => {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line
                eprintln!("[zec-payout] a signed payout was handed to Zcash");
                if let Some(s) = self.slots.get_mut(id) {
                    s.sent = Some(txid);
                }
            }
            None => eprintln!("[zec-payout] Zcash did not take the payout yet"),
        }
    }

    /// ⭐ A-F319 v13 — FIND A RELEASED LEG'S PAYMENT BY ITS MEMO in this node's own view (zec-light `vault_tagged`: the vault's own
    /// mined sends, completed by its `vault_sync`, whose output carries exactly the leg's memo, `payout_memo`), then follow it by its
    /// txid (no expiry: it is already mined, and one a reorganization unmines is let go at once and found again). Only the vault's
    /// own outgoing key made such an output, and every member checked the memo before signing, so it is the leg's payment, whoever
    /// proposed it and whether or not this node took part. The latest when more than one is mined (an honest vault pays a leg once).
    /// Searched in EVERY live key's view, each under its own key's tag (A-F319 v13, Codex REVIEW 3482298e33b6d0cb: a leg an earlier
    /// key paid is found in that key's view after the vault rotated). `true` when it is now followed.
    fn locate(&mut self, nf: &[u8; 32], views: &[LiveKey]) -> bool {
        let mut best: Option<(u64, String)> = None;
        let trail = self.payers.trail();
        for k in views {
            // ⭐ A-F339 v3: a trail key's view scanned through its tip BEFORE its answer is read, so an answer showing nothing is whole
            let whole = trail.contains(&(k.since_tick, k.ak))
                && view_of(k, "vault_tx", serde_json::json!({ "txid": "00".repeat(32) })).is_some_and(|a| a["scanned_height"].as_u64().zip(a["tip"].as_u64()).is_some_and(|(s, t)| s >= t));
            // CACHE-ONLY: the memo is this node's own derivation of the leg's tag under that key; the answer is its own view's
            let Some(v) = view_of(k, "vault_tagged", serde_json::json!({ "memo_hex": payout_memo(&k.seed, nf) })) else { continue };
            let found = v["found"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|f| Some((f["mined_height"].as_u64()?, f["txid"].as_str().filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))?.to_ascii_lowercase())))
                .max();
            if found.is_none() && whole {
                self.passed.entry(k.ak).or_default().insert(*nf);
            }
            best = best.max(found);
        }
        let Some((_, txid)) = best else { return false };
        self.floor.follow(&[*nf], &format!("{txid}@0"));
        true
    }

    /// ⭐ A-F339 v3 — THE TRAIL SLIDES (Codex REVIEW of ccb10fcee: "bounded peak state during a long recovery"; as
    /// `SolPayoutLane::slide_trail`): a trail key (retired, or learned from an archive) is passed on once its hand-overs are read whole
    /// (or it started at the walk's `floor` or before) and its view, scanned through its tip, showed the memo of no leg not found
    /// (`unfound`) this lap; its view is then no longer swept. So the keys searched are the live ones and a trail, never the history
    /// (`held_archives` learns no key while it holds `node_files::PAYER_TRAIL_MAX`). Once the trail is empty, every searched key's
    /// hand-overs are read whole and a leg is still not found, a new lap learns every key again from the live ones: at most once a
    /// [`SEARCH_LAP_MS`]. While a leg booked before A-F339 v2 is owed nothing is passed on (`PayerRows::walks_back`).
    /// CACHE-ONLY: where this node's own search looks; it moves no chain state.
    /// O1-INFINITY-REVIEWED: the trail's keys, each against the legs not found
    fn slide_trail(&mut self, keys: &[(u64, [u8; 32], [u8; 32])], unfound: &[[u8; 32]], floor: u64, now_ms: u64) {
        let again = self.payers.walks_back(self.book.obligations.keys()); // a key passed on can be learned again
        for (since, ak) in self.payers.trail().into_iter().filter(|_| again) {
            let read = since <= floor || self.archive_walks.get(&ak).is_some_and(KeyWalk::whole);
            let searched = unfound.iter().all(|nf| self.passed.get(&ak).is_some_and(|p| p.contains(nf)));
            if read && searched {
                self.payers.pass_on(&book_path(), since);
                self.passed.remove(&ak);
                self.archive_walks.remove(&ak);
            }
        }
        let walked = keys.iter().filter(|(since, ..)| *since > floor).all(|(_, ak, _)| self.archive_walks.get(ak).is_some_and(KeyWalk::whole));
        if !unfound.is_empty() && walked && self.payers.trail().is_empty() && self.lap_ms.is_none_or(|t| now_ms.saturating_sub(t) >= SEARCH_LAP_MS) {
            self.archive_walks.clear();
            self.passed.clear();
            self.lap_ms = Some(now_ms);
        }
    }

    /// F5: a round whose payout this node's own view shows mined [`crate::zec_watch::CONFIRMATIONS`] deep is released; a round that
    /// aged past `ROUND_TTL_MS` unsent is dropped (its leg unlocks and rides the next round); a round whose PCZT's expiry this
    /// node knows is dropped only once its view's tip is [`crate::zec_watch::CONFIRMATIONS`] past that expiry with the payout not
    /// ten deep (Zcash mines nothing after its expiry height, so it never will be), never while it can still be mined.
    // CACHE-ONLY: settles this node's own book from its own views (every live key's); it decides only its own issuance hold
    fn settle(&mut self, node: &mut Node, coin: u32, views: &[LiveKey], now_ms: u64) {
        let ids: Vec<[u8; 32]> = self.slots.keys().copied().collect();
        let mut moved = false;
        // A-F319 v12: the released legs whose payment this node's own view shows ten deep, to leave the book after this pass
        let mut covered: Vec<[u8; 32]> = Vec::new();
        for id in ids {
            let Some(s) = self.slots.get(&id).filter(|_| !self.parts.marked.contains(&id)) else { continue }; // a part move settles apart
            let (r, sent, since, handover) = (s.round.clone(), s.sent.clone(), s.since_ms, s.handover);
            // A-F319: the payout as this node follows it (sent by it, or the txid its own view read from the PCZT it judged)
            let followed = self.followed(&id, s).map(str::to_string);
            let expiry = self.readings.get(&id).and_then(|rd| rd.paid_by.as_ref()).map(|(_, e)| *e).filter(|e| *e > 0);
            let status = followed.as_deref().and_then(|t| tx_in(views, t));
            let tip = status.as_ref().and_then(|v| v["tip"].as_u64());
            let deep = status.as_ref().and_then(|v| match (v["mined_height"].as_u64(), v["tip"].as_u64()) {
                (Some(h), Some(tip)) if tip.saturating_sub(h) + 1 >= crate::zec_watch::CONFIRMATIONS => Some(h),
                _ => None,
            });
            let lapsed = match expiry {
                Some(e) => tip.is_some_and(|t| t >= e.saturating_add(crate::zec_watch::CONFIRMATIONS)),
                None => sent.is_none() && now_ms.saturating_sub(since) > ROUND_TTL_MS,
            };
            if handover.is_some() {
                // ⭐ A-F334 — CACHE-ONLY: a hand-over pays no leg and releases nothing; its round is dropped ten deep or lapsed. Its fee's
                // evidence is not this round's (RAM a restart loses): every custodian reads it from its own view (`handovers_seen`)
                if deep.is_some() || lapsed {
                    // CACHE-ONLY: a hand-over this node built in this run, ten deep in its own view; it decides only this node's own
                    // issuance hold (`SettleFloor::settled_own`)
                    if let Some(h) = deep {
                        self.floor.settled_own(h, &book_path()); // CACHE-ONLY: this node's own settlement record, written beside its book
                    }
                    self.nonces.retain(|(rid, _, _), _| *rid != id);
                    self.readings.remove(&id);
                    self.slots.remove(&id);
                }
                continue;
            }
            if let Some(mined) = deep {
                // A-F319 — CACHE-ONLY: the solvency reading never falls back below the height this payout was mined at
                // CACHE-ONLY: this node's own view showed it mined at `mined`, ten deep: a payment (`settled`), and since a slot is
                // only ever a round this node proposed in this run (its PCZT built here), it also stands for a lost record
                // (`SettleFloor::settled_own`)
                self.floor.settled(mined); // CACHE-ONLY: this node's own issuance-hold floor
                self.floor.settled_own(mined, &book_path()); // CACHE-ONLY: this node's own settlement record, written beside its book
                self.floor.unfollow(&r.leg);
                let ledger = node.ledger_here(coin);
                #[cfg(all(test, feature = "pins-harness"))]
                {
                    self.final_sale = final_sale(&self.book, &r, followed.as_deref(), mined);
                    if let Some(sale) = self.final_sale.clone() {
                        use crate::test_census::payouts::{observed, DirectSale};
                        observed(DirectSale::Zcash(sale));
                    }
                }
                node.queue_own_release(ledger, id, vec![r.leg], Vec::new());
                let _ = node.settle_reserve_release_observed(&r.leg); // CACHE-ONLY: Zcash buried it ten deep, by this node's own view
                self.book.obligations.remove(&r.leg);
                self.book.locks.remove(&r.leg);
                self.slots.remove(&id);
                self.readings.remove(&id);
                eprintln!("[zec-payout] ⭐ SETTLED — a payout is ten blocks deep on Zcash");
                moved = true;
            } else if lapsed {
                self.book.locks.remove(&r.leg);
                self.floor.unfollow(&r.leg); // past its expiry, unmined: the txid can never pay it
                self.nonces.retain(|(rid, _, _), _| *rid != id);
                self.readings.remove(&id);
                self.slots.remove(&id);
                moved = true;
            }
        }
        // A-F319 v12/v13 — CACHE-ONLY: a burn the chain released (custodians saw its payout ten deep) stays in the book, OWED, until
        // this node's own view shows the payment that pays it ten deep: a live round it sent or judged settles above; else the txid
        // it follows (kept in the record) is read here; else its view finds the payment by the leg's memo (`Self::locate`), then
        // follows that txid. No later burn, payment, relay or clock is needed: a quiet chain recovers on its own.
        // CACHE-ONLY: RELEASED is read from this node's applied chain state: the leg's peg-out applied at a height at or below the
        // tip, and pending no more. A release confirmed on chain forgets the nullifier (`PegLedger::release_confirm`), so
        // `is_burned` is no test of it
        let live: BTreeSet<[u8; 32]> = self.slots.iter().filter(|(id, s)| self.followed(id, s).is_some()).map(|(_, s)| s.round.leg).collect();
        let tip = node.tip_height();
        let released: Vec<[u8; 32]> =
            self.book.obligations.iter().filter(|(nf, o)| o.burn_height <= tip && !node.peg().release_pending(nf) && !live.contains(*nf) && !self.tags.dormant(node, nf)).map(|(nf, _)| *nf).collect();
        for nf in released {
            if self.floor.followed(&nf).is_none() {
                moved |= self.locate(&nf, views);
            }
            let Some((txid, expiry)) = self.floor.followed(&nf).and_then(|f| f.split_once('@')).and_then(|(t, e)| Some((t.to_string(), e.parse::<u64>().ok()?))) else {
                continue;
            };
            let Some(status) = tx_in(views, &txid) else { continue };
            let (mined, view_tip) = (status["mined_height"].as_u64(), status["tip"].as_u64());
            match (mined, view_tip) {
                (Some(h), Some(t)) if t.saturating_sub(h) + 1 >= crate::zec_watch::CONFIRMATIONS => {
                    self.floor.settled(h); // CACHE-ONLY: this node's own view shows the payment that pays this leg mined at `h`, ten deep
                    covered.push(nf);
                }
                (None, Some(t)) if t >= expiry.saturating_add(crate::zec_watch::CONFIRMATIONS) => {
                    self.floor.unfollow(&nf); // past its expiry, unmined: the leg's payment is another, found by its memo
                    moved = true;
                }
                _ => {}
            }
        }
        for nf in covered {
            self.floor.unfollow(&nf);
            self.book.obligations.remove(&nf);
            self.book.locks.remove(&nf);
            moved = true;
        }
        if moved {
            self.save();
        }
    }
}

/// The signing set of each spend: the first `min` slots by slot order whose commitments for EVERY spend are in, once that many are.
type Sets = BTreeMap<u32, BTreeMap<frost::Identifier, frost::round1::SigningCommitments>>;

fn signing_sets(r: &Round, min: u16, rd: &Reading) -> Option<Sets> {
    let want: BTreeSet<u32> = rd.spends.keys().copied().collect();
    let mut by_slot: BTreeMap<u16, BTreeMap<u32, frost::round1::SigningCommitments>> = BTreeMap::new();
    for p in &r.commits {
        for (slot, per) in &p.entries {
            let got: BTreeMap<u32, frost::round1::SigningCommitments> =
                per.iter().filter_map(|(a, b)| Some((*a, frost::round1::SigningCommitments::deserialize(b).ok()?))).collect();
            if got.keys().copied().collect::<BTreeSet<_>>() == want {
                by_slot.insert(*slot, got);
            }
        }
    }
    if by_slot.len() < usize::from(min) {
        return None;
    }
    let chosen: Vec<(u16, BTreeMap<u32, frost::round1::SigningCommitments>)> = by_slot.into_iter().take(usize::from(min)).collect();
    let mut sets: Sets = BTreeMap::new();
    for (slot, per) in chosen {
        let sid = crate::frost_zec::slot_id(slot)?;
        for (a, c) in per {
            sets.entry(a).or_default().insert(sid, c);
        }
    }
    Some(sets)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ B5-PAYOUT PIN — A MEMBER SIGNS ONLY THE PAYOUT ITS OWN BOOK OWES: a PCZT reading that pays the redeemer exactly
    /// `release − fee` in one output with all else change is signed (its spends and alphas taken); a reading that pays the redeemer
    /// one zatoshi more, pays a second outside address, pays nobody, or carries a fee past the cap is refused.
    /// TWO-PARTY-REVIEWED: one member's judgement over its own view's reading; the cross-node claim (the members' nodes sign one
    /// sealed PCZT and a zebrad takes the payout) is the zec-bridge real-node check, row B5-RUN.
    #[test]
    fn b5_a_zcash_payout_is_signed_only_when_it_pays_exactly_what_the_book_owes() {
        let ob = ZecObligation { release_zat: 100_000, redeem_to: "utest1redeemer".into(), burn_height: 1, pay_after: 0 };
        let a = "2a".to_string() + &"00".repeat(31);
        let memo = payout_memo(&[8; 32], &[1; 32]);
        let view = |outs: serde_json::Value| serde_json::json!({ "sighash_hex": "11".repeat(32), "actions": outs, "fee_zat": 10_000 });
        let good = view(serde_json::json!([
            { "index": 0, "to": "utest1redeemer", "own": false, "zat": 90_000, "needs_sig": true, "alpha_hex": a, "memo_hex": memo },
            { "index": 1, "to": "utest1vaultchange", "own": true, "zat": 5_000, "needs_sig": false, "alpha_hex": a },
        ]));
        let rd = judge_reading(&ob, 10_000, &good, "00", &memo, |_| false).expect("the owed payout is signed");
        assert_eq!(rd.spends.len(), 1, "only the real spend is signed");
        let more = view(serde_json::json!([{ "index": 0, "to": "utest1redeemer", "own": false, "zat": 90_001, "needs_sig": true, "alpha_hex": a, "memo_hex": memo }]));
        assert!(judge_reading(&ob, 10_000, &more, "00", &memo, |_| false).is_none(), "⛔ one zatoshi more than owed");
        let second = view(serde_json::json!([
            { "index": 0, "to": "utest1redeemer", "own": false, "zat": 90_000, "needs_sig": true, "alpha_hex": a, "memo_hex": memo },
            { "index": 1, "to": "utest1thief", "own": false, "zat": 1, "needs_sig": false, "alpha_hex": a, "memo_hex": memo },
        ]));
        assert!(judge_reading(&ob, 10_000, &second, "00", &memo, |_| false).is_none(), "⛔ a second outside output");
        let nobody = view(serde_json::json!([{ "index": 0, "to": "utest1vaultchange", "own": true, "zat": 90_000, "needs_sig": true, "alpha_hex": a }]));
        assert!(judge_reading(&ob, 10_000, &nobody, "00", &memo, |_| false).is_none(), "⛔ pays the redeemer nothing");
        assert!(judge_reading(&ob, 60_000, &good, "00", &memo, |_| false).is_none(), "⛔ a fee past the cap");
        // ⭐ A-F250: the fee the PCZT really leaves (its verified spends minus its verified outputs) is bounded by the round's
        let mut dearer = good.clone();
        dearer["fee_zat"] = serde_json::json!(10_001);
        assert!(judge_reading(&ob, 10_000, &dearer, "00", &memo, |_| false).is_none(), "⛔ the PCZT leaves more than the round's fee (value leaving unseen)");
        let mut cheaper = good.clone();
        cheaper["fee_zat"] = serde_json::json!(9_000);
        assert!(judge_reading(&ob, 10_000, &cheaper, "00", &memo, |_| false).is_some(), "a fee under the round's stays in the vault as its own change");
        let mut blind = good.clone();
        blind.as_object_mut().expect("a view is an object").remove("fee_zat");
        assert!(judge_reading(&ob, 10_000, &blind, "00", &memo, |_| false).is_none(), "⛔ a view that does not state the fee (an older zec-light)");
        // ⭐ A-F319 v13: the payout carries exactly its leg's tag, or no member signs it
        let mut untagged = good.clone();
        untagged["actions"][0]["memo_hex"] = serde_json::Value::Null;
        assert!(judge_reading(&ob, 10_000, &untagged, "00", &memo, |_| false).is_none(), "⛔ a payout without its leg's memo");
        assert!(judge_reading(&ob, 10_000, &good, "00", &payout_memo(&[8; 32], &[2; 32]), |_| false).is_none(), "⛔ a payout tagged for another leg");
    }

    /// ⭐ PILLAR 11 PIN — EVERY SPEND OF A PCZT IS SIGNED BY ONE SET: `signing_sets` keeps only a slot whose commitments cover EVERY
    /// spend the reading names (a slot short of one spend, or with an undecodable commitment, is no member of any set), takes the
    /// first `min` such slots by slot order, gives every spend the SAME slots, and gives nothing until `min` slots qualify.
    /// TWO-PARTY-REVIEWED: one member's view of a round; the members' exchange is the zec-bridge check (row B5-RUN).
    #[test]
    fn pillar11_every_spend_is_signed_by_the_same_first_min_slots() {
        let (shares, _public) = frost::keys::generate_with_dealer(5, 2, frost::keys::IdentifierList::Default, crate::frost_zec::OsEntropy).expect("a dealt key");
        let commit_of = |slot: u16| -> Vec<u8> {
            let share = crate::frost_zec::slot_id(slot).and_then(|id| shares.get(&id)).expect("a dealt slot");
            frost::round1::commit(share.signing_share(), &mut crate::frost_zec::OsEntropy).1.serialize().expect("a commitment serializes")
        };
        let both = |slot: u16| (slot, vec![(0u32, commit_of(slot)), (1u32, commit_of(slot))]);
        let part = |member: u8, entries: Vec<(u16, Vec<(u32, Vec<u8>)>)>| Part { member: [member; 32], entries, pubkey: Vec::new(), sig: Vec::new() };
        let rd = Reading { pczt_hex: String::new(), sighash: [1; 32], spends: [(0u32, [2u8; 32]), (1u32, [3u8; 32])].into_iter().collect(), paid_by: None };
        let mut r = Round { vault: 0, since_tick: 1, coin: 6, leg: [1; 32], fee: 10_000, pczt_digest: [5; 32], sealed: vec![], commits: vec![], shares: vec![] };
        r.commits = vec![part(1, vec![(0, vec![(0, commit_of(0))]), (1, vec![(0, commit_of(1)), (1, vec![9, 9])]), both(3)])];
        assert!(signing_sets(&r, 2, &rd).is_none(), "⛔ slot 0 covers one spend and slot 1's second commitment does not decode: one slot qualifies");
        r.commits.push(part(2, vec![both(4), both(2)]));
        let sets = signing_sets(&r, 2, &rd).expect("three slots qualify, two are taken");
        assert_eq!(sets.keys().copied().collect::<Vec<u32>>(), vec![0, 1], "a set for every spend");
        let want: Vec<frost::Identifier> = [2u16, 3].iter().filter_map(|s| crate::frost_zec::slot_id(*s)).collect();
        for (spend, set) in &sets {
            assert_eq!(set.keys().copied().collect::<Vec<_>>(), want, "spend {spend}: the first two qualifying slots by slot order");
        }
        assert_eq!(signing_sets(&r, 3, &rd).map(|s| s[&0].len()), Some(3));
        assert!(signing_sets(&r, 4, &rd).is_none(), "⛔ never fewer than min");
    }

    /// A loopback stand-in for the custodian's `zec-light` view (`MONEROUSD_ZEC_LIGHT_URL`): it answers every call with `txid` over
    /// the socket and keeps each request body in memory, so a test sees what was handed to Zcash and how many times.
    fn stub_view(txid: &'static str) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::Read;
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let url = format!("http://127.0.0.1:{}", l.local_addr().expect("its address").port());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = std::sync::Arc::clone(&seen);
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                s.set_read_timeout(Some(std::time::Duration::from_millis(400))).expect("a read timeout");
                let mut got = Vec::new();
                let mut buf = [0u8; 8192];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                log.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(String::from_utf8_lossy(&got).into_owned());
                let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"txid":"{txid}"}}}}"#);
                let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                std::io::copy(&mut reply.as_bytes(), &mut s).expect("the reply goes back over the socket");
            }
        });
        (url, seen)
    }

    /// ⭐ PILLAR 11 (lane eco, 2026-12-07; the landing gate counted `send_if_signed` untested on fd10/fd11) — A ROUND IS HANDED TO
    /// ZCASH ONCE, BY ITS PROPOSER FIRST, AND ONLY WITH SHARES THAT SIGN: a round whose two slots' shares are real FROST shares over
    /// its sighash is aggregated and handed to the view (`vault_finish`) with the spend's 64-byte signature; another member waits
    /// out the proposer's slot (`PROPOSER_SLOT_MS`) before it sends; a round whose second share is not its slot's signs nothing and
    /// is never handed over; a round already sent is never sent again. The judge is taken from this node's own reading of the round
    /// (its cache, `readings`): the judge's own rule is pinned by `b5_a_zcash_payout_is_signed_only_when_it_pays_exactly_what_the_book_owes`.
    /// TWO-PARTY-REVIEWED: one member's send over shares two dealt slots made; the cross-node payout is the zec-bridge check (B5-RUN).
    #[test]
    fn send_if_signed_hands_zcash_a_round_once_after_the_proposers_slot_and_only_with_shares_that_sign() {
        let (url, seen) = stub_view("ab12");
        std::env::set_var("MONEROUSD_ZEC_LIGHT_URL", &url);
        let mut p = crate::params::ChainParams::default();
        p.genesis_parity_commit = crate::params::network_genesis_prefix("testnet");
        p.net_prefix_len = p.genesis_parity_commit.len();
        let mut g = crate::node::tests::genesis_block();
        g.header = crate::block::genesis_header_for_network(&crate::params::network_genesis_prefix("testnet"));
        let node = Node::with_params(g, p).expect("a testnet node builds");
        assert!(!ZecPayoutLane::am_proposer(&node), "PRECONDITION: a node with no custody seat is not this slot's proposer");

        let (dealt, public) = frost::keys::generate_with_dealer(3, 2, frost::keys::IdentifierList::Default, crate::frost_zec::OsEntropy).expect("a dealt key");
        let kp = |slot: u16| {
            let sid = crate::frost_zec::slot_id(slot).expect("a slot");
            frost::keys::KeyPackage::try_from(dealt.get(&sid).expect("a dealt share").clone()).expect("a key package")
        };
        let k = Keys { vault: 0, coin: crate::peg::COIN_ZEC_ASSET_ID, since_tick: 1, ak: [0; 32], seed: [0; 32], public, mine: BTreeMap::new(), min: 2 };
        let cur = Dest { vault: k.vault, coin: k.coin, since_tick: k.since_tick, ak: k.ak, seed: Some(k.seed) };
        let kem = (Vec::new(), Vec::new());
        let alpha = [2u8; 32];
        let rd = Reading { pczt_hex: "00".into(), sighash: [1; 32], spends: [(0u32, alpha)].into_iter().collect(), paid_by: None };
        // slots 0 and 1 commit and sign spend 0 over the reading's sighash, as two members' `contribute` does
        let signed_round = |leg: u8, swap_second_share: bool| {
            let (n0, c0) = crate::frost_zec::sign_commit(&kp(0));
            let (n1, c1) = crate::frost_zec::sign_commit(&kp(1));
            let (c0b, c1b) = (c0.serialize().expect("c0"), c1.serialize().expect("c1"));
            let set: BTreeMap<frost::Identifier, frost::round1::SigningCommitments> =
                [(crate::frost_zec::slot_id(0).expect("slot 0"), c0), (crate::frost_zec::slot_id(1).expect("slot 1"), c1)].into_iter().collect();
            let pkg = frost::SigningPackage::new(set, &rd.sighash);
            let s0 = crate::frost_zec::sign_share(&pkg, &n0, &kp(0), &alpha).expect("slot 0 signs").serialize();
            let s1 = crate::frost_zec::sign_share(&pkg, &n1, &kp(1), &alpha).expect("slot 1 signs").serialize();
            let part = |member: u8, slot: u16, b: Vec<u8>| Part { member: [member; 32], entries: vec![(slot, vec![(0u32, b)])], pubkey: Vec::new(), sig: Vec::new() };
            Round {
                vault: 0,
                since_tick: 1,
                coin: k.coin,
                leg: [leg; 32],
                fee: 10_000,
                pczt_digest: [5; 32],
                sealed: vec![],
                commits: vec![part(1, 0, c0b), part(2, 1, c1b)],
                shares: vec![part(1, 0, s0.clone()), part(2, 1, if swap_second_share { s0 } else { s1 })],
            }
        };
        let mut lane = ZecPayoutLane {
            #[cfg(all(test, feature = "pins-harness"))]
            final_sale: None,
            book: ZecBook::default(),
            slots: BTreeMap::new(),
            nonces: BTreeMap::new(),
            readings: BTreeMap::new(),
            last_poll_ms: 0,
            floor: crate::node_files::SettleFloor::known(0),
            tags: crate::node_files::BurnTags::default(),
            handover_costs: BTreeMap::new(),
            dests: BTreeMap::new(),
            payers: crate::node_files::PayerRows::default(),
            archive_at: 0,
            archive_walks: BTreeMap::new(),
            passed: BTreeMap::new(),
            lap_ms: None,
            name_reads: BTreeMap::new(),
            swept: crate::node_files::SweptDeposits::default(),
            parts: PartState::default(),
            seen: None,
        };
        // every round here is under the current key (`k`'s row), so the round's own keys are `k` and the FROST lane is not read
        let frost = crate::frost_lane::FrostLane::new();
        let slot_ms = crate::btc_payout::PROPOSER_SLOT_MS;
        let calls = || seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len();

        // a round whose second share is slot 0's, not slot 1's: nothing aggregates, nothing is handed over
        let forged = signed_round(9, true);
        let forged_id = forged.id();
        lane.readings.insert(forged_id, rd.clone());
        lane.slots.insert(forged_id, Slot { round: forged, since_ms: 0, sent: None, handover: None });
        lane.send_if_signed(&forged_id, &node, &frost, &cur, Some(&k), &kem, 10 * slot_ms);
        assert_eq!(lane.slots[&forged_id].sent, None, "⛔ a round whose share is not its slot's was handed to Zcash");
        assert_eq!(calls(), 0, "⛔ the view was asked to finish a round that signs nothing");

        let r = signed_round(1, false);
        let id = r.id();
        lane.readings.insert(id, rd.clone());
        lane.slots.insert(id, Slot { round: r, since_ms: 1_000, sent: None, handover: None });
        lane.send_if_signed(&id, &node, &frost, &cur, Some(&k), &kem, 1_000 + slot_ms - 1);
        assert_eq!(lane.slots[&id].sent, None, "⛔ another member sent inside the proposer's slot");
        assert_eq!(calls(), 0);

        lane.send_if_signed(&id, &node, &frost, &cur, Some(&k), &kem, 1_000 + slot_ms);
        assert_eq!(lane.slots[&id].sent.as_deref(), Some("ab12"), "past the proposer's slot the member sends the signed round");
        assert_eq!(calls(), 1, "one hand-over");
        let body = seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner)[0].clone();
        assert!(body.contains("vault_finish") && body.contains("sig_hex"), "the view is asked to finish with the spend's signature: {body}");
        let sig_hex = body.split("\"sig_hex\":\"").nth(1).and_then(|s| s.split('"').next()).unwrap_or_default();
        assert_eq!(sig_hex.len(), 128, "the spend-auth signature is 64 bytes");

        lane.send_if_signed(&id, &node, &frost, &cur, Some(&k), &kem, 10 * slot_ms);
        assert_eq!(calls(), 1, "⛔ a round already sent was handed to Zcash again");

        // PILLAR 11 (S-UNTESTED, lane speed5-tests, 2026-12-10): `contribute` adds NOTHING to a round its own judge refuses — a
        // round for another vault, and one naming a leg this node's book does not owe: no commitment, no share, no lock, no nonce
        for mut refused in [Round { vault: 1, ..signed_round(3, false) }, signed_round(4, false)] {
            let before = refused.clone();
            assert!(!lane.contribute(&mut refused, &node, &k, &cur, &kem, (&[], &[])), "⛔ a refused round grew");
            assert_eq!(refused, before, "⛔ a refused round was given a commitment or a share");
        }
        assert!(lane.book.locks.is_empty() && lane.nonces.is_empty(), "⛔ a refused round locked a leg or drew a nonce");
        assert_eq!(calls(), 1, "a refused round asks the view nothing");
        std::env::remove_var("MONEROUSD_ZEC_LIGHT_URL");
    }
}
