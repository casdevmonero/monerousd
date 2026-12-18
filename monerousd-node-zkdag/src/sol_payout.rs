// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ B4-SIGN — THE SOLANA PAYOUT LANE: how a burn owed in SOL is paid from the vault account, signed by the vault's FROST key in two
//! rounds over the mesh, and observed FINALIZED by each custodian on its own source; and how each minted deposit account is swept
//! into the vault the same way (audit docs/BRIDGE-ETH-WIRING-DEEP-AUDIT-20261128.md B4; spec §3.2).
//!
//! THE SHAPE (BORROWED: this chain's Ether and Monero payout lanes; FROST's two-round signing, RFC 9591 §5). The slot's proposer
//! gossips a ROUND: the source (the vault account, or one deposit account by its tag), the burns it pays (nullifiers; none for a
//! sweep), a recent blockhash its own source holds valid, the fee, and for a sweep the lamports it moves. NO DESTINATION AND NO
//! AMOUNT OF A PAYOUT RIDES THE MESH (DB-110): every custodian rebuilds the payouts, and so the exact Solana message, from its own
//! book (`message_of`). A custodian that agrees adds, for each of its slots, a round-1 commitment (its nonces kept here, used once);
//! the first `min` commitments by slot order are the signing set; each signing slot adds its share over that set and the message;
//! with every share in, any member aggregates the one Ed25519 signature Solana checks and sends the transaction. Every member's part
//! of a round (its commitments, its shares) is signed with its validator ML-DSA key, so a forged commitment cannot spoil a round.
//!
//! THE GUARDS (the other lanes' F1–F7): F1 a burn is paid only from a final block and after its pay-after; F2 the vault account is the
//! group key the chain recorded for this row (`PegLedger::vault_coin_key`), and a deposit account its re-randomization by a tag this
//! node booked from the mint; F4 a lock per burn, and Solana's own one-signature-per-message rule: the blockhash ages out, so a stale
//! round can never be replayed; F5 the release is queued only when this node's own source shows the transaction FINALIZED with no
//! error; F7 the fee is at most `btc_payout::FEE_CEIL_MULTIPLE` times Solana's per-signature fee, paid by the burns themselves (each
//! payout is its release minus its share of the fee), so the vault never pays out more than the burns released.
//! §9.6 (a lane, not a door): nothing enters consensus except the release object (`Class::ReleaseConfirm`). (5) bounded: at most
//! `PAYOUTS_MAX` legs and `frost_sol::SLOTS` commitments and shares a round. (7) SCALE: a vault's sixteen members and sixty slots,
//! whatever the bonded set. (8) (c) keys, as a threshold: fewer than `min` slots sign nothing, and each signs only the message its
//! own node rebuilt.
//! LONG-TERM: the book holds one row per burn the chain still owes and per minted deposit not yet swept; rounds and nonces are RAM,
//! dropped at settlement or when their blockhash ages out.
//! CLASSICAL-BRIDGE-ENDPOINT: the signature is Solana's own (made by `frost_sol`), the foreign chain's endpoint.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::frost_sol::{self, keys, round1, round2, Identifier, SigningPackage, VerifyingKey};
use crate::node::Node;
use crate::protocol::WireMsg;
use crate::sol::SolRpc;

/// The most burns one Solana transaction pays (a legacy transaction is at most 1,232 bytes; a transfer instruction with its new
/// recipient key and its reference key, A-F319 v13, takes 82 of them, so twelve fill 1,150 with the signature, header and blockhash).
pub const PAYOUTS_MAX: usize = 12;
/// ⭐ A-F319 v13 — the signatures one page of a reference key's history reads (`SolRpc::signatures_for`), each then checked for its
/// signer (`SolRpc::fee_payer`): the bound on what one poll spends to find one leg's payment.
pub const LOCATE_PAGE: usize = 16;
/// ⭐ A-F319 v13 — the released legs one poll searches for (each one page), taken in turn after the last one searched.
pub const LOCATE_LEGS: usize = 4;
/// Solana's fee per signature (lamports): a vault payout has one signature.
pub const FEE_PER_SIGNATURE: u64 = 5_000;
/// The lane's poll.
pub const POLL_MS: u64 = crate::btc_payout::PAYOUT_POLL_MS;

/// One burn's SOL obligation as THIS custodian opened it (lamports).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolObligation {
    pub release_lamports: u64,
    pub redeem_to: String,
    pub burn_height: u64,
    pub pay_after: u64,
}

/// The custodian's SOL book.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SolBook {
    pub obligations: BTreeMap<[u8; 32], SolObligation>,
    pub locks: BTreeMap<[u8; 32], [u8; 32]>,
    /// minted deposits to sweep, by tag: (the row they were minted under, the deposit account)
    pub deposits: BTreeMap<[u8; 32], (u64, [u8; 32])>,
}

/// One member's part of a round: its slots' entries, signed by its validator key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    pub member: [u8; 32],
    pub entries: Vec<(u16, Vec<u8>)>,
    pub pubkey: Vec<u8>,
    pub sig: Vec<u8>,
}

/// A signing round as it rides the mesh.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Round {
    pub vault: u32,
    pub since_tick: u64,
    pub coin: u32,
    /// ⭐ (Codex REVIEW 2808dce1cf2758f7) the row whose vault account the round pays into: the CURRENT row its signers know (a
    /// payout's, its own). Part of what is signed, so every custodian that sees a move, member or not, knows both rows it names.
    pub to_since: u64,
    /// `None`: the vault account pays `legs`; `Some(tag)`: the deposit account of `tag` sweeps `sweep_lamports` into the vault
    pub source: Option<[u8; 32]>,
    pub legs: Vec<[u8; 32]>,
    pub sweep_lamports: u64,
    pub blockhash: [u8; 32],
    pub fee: u64,
    /// ⭐ A-F339 v2 — a replaced row's hand-over: the giving row's archive under the receiving row's view seed (`node_files::row_archive`),
    /// as the proposer formed it; `None` when the proposer holds no seed to form it with, and on every other round
    pub archive: Option<[[u8; 32]; 2]>,
    /// ⭐ A-F339 v4 — on a payout only: the start tick of a REPLACED row the payout also names (`archive` then holds that row's
    /// archive under the paying row's view seed, [`naming_due`]); `None` on every other round. Outside the derived encoding: a
    /// round naming none is the same bytes and the same id as before it existed, so a node a version behind co-signs it; one
    /// naming a row carries the tick after the round's bytes ([`Self::encode`]), which such a node refuses whole.
    #[serde(skip)]
    pub names: Option<u64>,
    pub commits: Vec<Part>,
    pub shares: Vec<Part>,
}

impl Round {
    /// The round's name: everything its signers sign over (the parts excluded).
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        let core = (self.vault, self.since_tick, self.coin, self.to_since, self.source, &self.legs, self.sweep_lamports, self.blockhash, self.fee, self.archive);
        let mut h = blake3::Hasher::new_derive_key("musdm.sol.payout.round.v2");
        h.update(&postcard::to_stdvec(&core).unwrap_or_default());
        // ⭐ A-F339 v4: the row a payout names, after the core (a core's bytes end where it does: no other core reads as this one)
        if let Some(named) = self.names {
            h.update(b"names").update(&named.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }

    fn part_statement(id: &[u8; 32], kind: u8, p: &Part) -> Vec<u8> {
        let mut m = crate::pqauth::node_statement(b"musdm.sol.payout.part.v1");
        m.extend_from_slice(id);
        m.push(kind);
        m.extend_from_slice(&p.member);
        m.extend_from_slice(blake3::hash(&postcard::to_stdvec(&p.entries).unwrap_or_default()).as_bytes());
        m
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Round> {
        // ⭐ A-F339 v4: a round naming none is the round's bytes alone; one naming a row, those bytes and then the row's start tick
        let r: Round = crate::chain_object::decode_exact(bytes)
            .or_else(|| crate::chain_object::decode_exact::<(Round, u64)>(bytes).map(|(r, named)| Round { names: Some(named), ..r }))?;
        let parts_ok = |ps: &[Part]| ps.len() <= crate::custody_vaults::VAULT_MAX && ps.iter().all(|p| p.entries.len() <= usize::from(frost_sol::SLOTS));
        // a sweep names no burn; no source with burns is a payout, with none a replaced row's hand-over (A-F334)
        let legs_ok = r.legs.len() <= PAYOUTS_MAX && r.legs.windows(2).all(|w| w[0] < w[1]) && (r.source.is_none() || r.legs.is_empty());
        // ⭐ A-F339 v4: only a payout names a row, with its archive and one leg fewer (the notice's bytes, `sol::payouts_naming_message`)
        let names_ok = r.names.is_none() || (r.source.is_none() && !r.legs.is_empty() && r.legs.len() < PAYOUTS_MAX && r.archive.is_some());
        (legs_ok && names_ok && parts_ok(&r.commits) && parts_ok(&r.shares)).then_some(r)
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self.names {
            None => postcard::to_stdvec(self).unwrap_or_default(),
            Some(named) => postcard::to_stdvec(&(self, named)).unwrap_or_default(),
        }
    }
}

/// ⭐ THE PAYOUTS A ROUND MEANS, FROM THIS CUSTODIAN'S OWN BOOK: each leg's redeemer and its release minus its share of the fee;
/// `None` when a leg is not in the book, an address does not parse, or a share is more than a `FEE_SHARE_MAX_DIVISOR`-th of a release.
#[must_use]
pub fn payouts_of(book: &SolBook, legs: &[[u8; 32]], fee: u64) -> Option<Vec<([u8; 32], u64)>> {
    let n = u64::try_from(legs.len()).ok().filter(|n| *n > 0)?;
    let share = fee.div_ceil(n);
    legs.iter()
        .map(|nf| {
            let ob = book.obligations.get(nf)?;
            let to = crate::sol::parse_address(&ob.redeem_to)?;
            if share.saturating_mul(crate::btc_payout::FEE_SHARE_MAX_DIVISOR) > ob.release_lamports {
                return None;
            }
            Some((to, ob.release_lamports.checked_sub(share).filter(|l| *l > 0)?))
        })
        .collect()
}

/// ⭐ A-F334 — THE ONE RULE for a replaced row's SOL: nothing booked under it still waits (`waiting`), and every account read
/// (`lamports`, `None` when the source did not answer whole) holds at most one signature's fee: dust no transfer can move.
#[must_use]
pub fn row_empty(waiting: bool, lamports: Option<Vec<u64>>) -> bool {
    !waiting && lamports.is_some_and(|l| !l.is_empty() && l.iter().all(|x| *x <= FEE_PER_SIGNATURE))
}

/// ⭐ A-F335 / A-F334 — A MOVE'S FEE, the evidence a custodian of the vault judges before it signs the `Class::ReserveCost` that
/// books it (`SolPayoutLane::judge_cost`): a sweep of a deposit account (`tag`, under the row `since_tick` it was minted under) or a
/// replaced row's hand-over (`tag: None`, the row's own vault account), into the vault account of row `to_since`; the Solana
/// transaction (its signature, Base58), the fee it paid, the finalized slot it landed in and whether it succeeded (a failed one
/// pays its fee too). The mint counted the deposit's whole lamports and the vault received them less this fee, so until the chain
/// books it the reserve is one fee above what the accounts hold. A payout's fee is never one: each burn paid its share of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolCost {
    pub vault: u32,
    pub since_tick: u64,
    pub tag: Option<[u8; 32]>,
    pub to_since: u64,
    pub sig: String,
    pub fee: u64,
    pub slot: u64,
    pub ok: bool,
}

/// The prefix that marks a Solana move's cost evidence among every lane's (`node_runtime::reserve_cost_tick` tries each judge).
const SOL_COST_TAG: &[u8] = b"musdm.sol.cost.v1";

impl SolCost {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = SOL_COST_TAG.to_vec();
        b.extend_from_slice(&postcard::to_stdvec(self).unwrap_or_default());
        b
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<SolCost> {
        crate::chain_object::decode_exact(bytes.strip_prefix(SOL_COST_TAG)?)
    }

    /// The 32 bytes the reserve cost is booked under (`PegLedger::reserve_cost_key`): the transaction's signature, hashed.
    #[must_use]
    pub fn key(&self) -> [u8; 32] {
        cost_key(&self.sig)
    }
}

/// The key a Solana move's fee is booked under: its signature (Base58), hashed; one booking per transaction.
#[must_use]
pub fn cost_key(sig: &str) -> [u8; 32] {
    *blake3::Hasher::new_derive_key("musdm.sol.cost.txid.v1").update(sig.as_bytes()).finalize().as_bytes()
}

/// ⭐ A-F335 — a sweep or hand-over this node aggregated, recorded BEFORE it is sent, so a restart still finds its fee: the row
/// that signed it, the deposit's tag (`None`: the row's own vault account), its blockhash (unlanded once that ages out) and
/// ⭐ (Codex REVIEW 2808dce1cf2758f7) the row whose vault account it pays, the CURRENT row this node's message named: both rows
/// stay held from retiring until the fee is booked, though the receiving row is replaced meanwhile. `to_since: None` only for a
/// move a first-format journal recorded (its receiver unknown: every row of the vault is held until it resolves).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolPending {
    pub since_tick: u64,
    pub tag: Option<[u8; 32]>,
    pub blockhash: [u8; 32],
    pub to_since: Option<u64>,
}

/// The lane's moves whose fee is owed to the reserve: aggregated and not yet final (`pending`, by signature), and final, judged
/// true and not yet booked (`evidence`, by `SolCost::key`). A sibling of the book (its own file, so a book written by an older build
/// still reads).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolCosts {
    pub pending: BTreeMap<String, SolPending>,
    pub evidence: BTreeMap<[u8; 32], Vec<u8>>,
}

/// The costs file's mark from its second format on (the first, b3eab73b8's, carried no mark and no receiving row).
pub const SOL_COSTS_TAG: &[u8] = b"musdm.sol.costs.v2";

#[derive(Deserialize)]
struct SolPendingV1 {
    since_tick: u64,
    tag: Option<[u8; 32]>,
    blockhash: [u8; 32],
}

#[derive(Deserialize)]
struct SolCostsV1 {
    pending: BTreeMap<String, SolPendingV1>,
    evidence: BTreeMap<[u8; 32], Vec<u8>>,
}

impl SolCosts {
    /// The file's bytes: the mark, then the record.
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        Some([SOL_COSTS_TAG, &postcard::to_allocvec(self).ok()?].concat())
    }

    /// The record a costs file holds, in either format, read whole; a first-format move names no receiving row.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        if let Some(body) = bytes.strip_prefix(SOL_COSTS_TAG) {
            return crate::chain_object::decode_exact(body);
        }
        let v1: SolCostsV1 = crate::chain_object::decode_exact(bytes)?;
        let pending = v1.pending.into_iter().map(|(s, p)| (s, SolPending { since_tick: p.since_tick, tag: p.tag, blockhash: p.blockhash, to_since: None })).collect();
        Some(SolCosts { pending, evidence: v1.evidence })
    }
}

fn costs_path() -> PathBuf {
    crate::persist::state_dir().join(format!("sol-costs-{}.bin", crate::persist::lane_file_tag()))
}

/// ⭐ A-F335 — the fees `evidence` holds that a balance read at `slot` no longer shows and the chain has not booked: each landed at
/// or below that slot (one above it is not in the reading yet: counting it would credit a fee the accounts still hold). One fee per
/// transaction (`SolCost::key`).
#[must_use]
pub fn fees_in_flight(evidence: &BTreeMap<[u8; 32], Vec<u8>>, booked: impl Fn(&[u8; 32]) -> bool, slot: u64) -> u64 {
    evidence.iter().filter(|(k, _)| !booked(k)).filter_map(|(_, e)| SolCost::decode(e)).filter(|e| e.slot <= slot).fold(0u64, |t, e| t.saturating_add(e.fee))
}

/// ⭐ A-F335 — THE ONE JUDGE OF A MOVE'S FEE: `e` is true of the finalized transaction `m` (this custodian's own source's reading of
/// `e.sig`) when `m` is exactly one of the vault's own moves of its own coins: one signer, the account it names as paying, one
/// other account it pays, and the System Program, nothing else; the payer is the deposit account `e.tag` re-randomized from the
/// recorded key of row `e.since_tick` (a sweep), or that row's own vault account (a hand-over); the account paid is the recorded
/// vault account of row `e.to_since`; and the slot, success and fee are what `m` shows. ⭐ A-F339 v2: a hand-over may also carry
/// the receiving row's find key and two accounts of the giving row's sealed archive (`handover_message`), which no judge needs to
/// open: the move is the same move either way. Only the vault's key signs for its own accounts and the coins stay in the vault, so
/// the fee is a true cost of the reserve. A burn's release to its redeemer never passes, even to an address that is a row's vault
/// account: each of its transfers carries the leg's reference key (A-F319 v13), so it names four accounts or more, and none is the
/// receiving row's find key; nor does anyone else's transaction, whatever it carries. The fee, or `None`.
#[must_use]
pub fn judge_move(node: &Node, e: &SolCost, m: &crate::sol::SolMove) -> Option<u64> {
    let coin = crate::peg::COIN_SOL_ASSET_ID;
    if e.vault != node.vault_here() || m.slot != e.slot || m.ok != e.ok || m.fee != e.fee || e.fee == 0 || m.signers != 1 {
        return None;
    }
    let live = |vault: u32, since: u64| node.peg().vault_coin_key(vault, since, coin).filter(|_| node.peg().vault_keys(vault).iter().any(|r| r.since_tick == since));
    let key = live(e.vault, e.since_tick)?;
    let payer = match e.tag {
        Some(tag) => frost_sol::deposit_account(&VerifyingKey::deserialize(&key).ok()?, &tag)?,
        None => key,
    };
    dest_vaults(node, e.vault).iter().filter_map(|v| live(*v, e.to_since)).any(|to| pays_into(e, m, &payer, &to)).then_some(e.fee)
}

/// Whether the finalized move `m` is the plain or archived move `e` names from account `payer` into the live vault account `to`.
fn pays_into(e: &SolCost, m: &crate::sol::SolMove, payer: &[u8; 32], to: &[u8; 32]) -> bool {
    let (system, find) = (crate::sol::system_program(), crate::sol::address(&archive_find_key(to)));
    let plain = m.keys == [crate::sol::address(payer), crate::sol::address(to), system.clone()];
    let archived = e.tag.is_none() && m.keys.len() == 6 && m.keys[..3] == [crate::sol::address(payer), crate::sol::address(to), find] && m.keys[5] == system;
    // ⭐ A-F359: the row's own part move to another vault, named as paying into its own row (`to_since == since_tick`): the part
    // arrives whole and the fee is the paying vault's own cost
    let part = e.tag.is_none() && to == payer && part_shaped(m, None) && m.keys[0] == crate::sol::address(payer);
    plain || archived || part
}

/// The shares a round carries for the slots of its signing set `set`, one a slot (a share that does not parse is left out).
fn shares_in(r: &Round, set: &BTreeMap<Identifier, round1::SigningCommitments>) -> BTreeMap<Identifier, round2::SignatureShare> {
    let entries = r.shares.iter().flat_map(|p| p.entries.iter());
    entries.filter_map(|(slot, b)| Some((frost_sol::slot_id(*slot)?, round2::SignatureShare::deserialize(b).ok()?))).filter(|(sid, _)| set.contains_key(sid)).collect()
}

/// ⭐ A-F335 — the evidence of the finalized move `m` (signature `sig`) signed by row `since_tick` (from its deposit account `tag`,
/// else its own vault account), when [`judge_move`] judges it: paid into the live vault account it names.
#[must_use]
pub fn cost_from(node: &Node, coin: u32, sig: &str, since_tick: u64, tag: Option<[u8; 32]>, m: &crate::sol::SolMove) -> Option<SolCost> {
    let vault = node.vault_here();
    let to = m.keys.get(1)?;
    let into = |v: u32| node.peg().vault_keys(v).iter().find(|r| node.peg().vault_coin_key(v, r.since_tick, coin).map(|a| crate::sol::address(&a)).as_ref() == Some(to)).map(|r| r.since_tick);
    let to_since = if tag.is_none() && part_shaped(m, None) { since_tick } else { dest_vaults(node, vault).into_iter().find_map(into)? };
    let e = SolCost { vault, since_tick, tag, to_since, sig: sig.to_string(), fee: m.fee, slot: m.slot, ok: m.ok };
    judge_move(node, &e, m).map(|_| e)
}

/// Whether a move of `lamports` into the vault account `to` lands: Solana refuses (and still charges the fee of) a transfer that
/// leaves its receiver holding less than the rent-exempt minimum. `None` when the source does not answer.
fn move_lands(rpc: &SolRpc, to: &[u8; 32], lamports: u64) -> Option<bool> {
    let held = rpc.balance(&crate::sol::address(to), "finalized").ok()?;
    Some(held.saturating_add(lamports) >= rpc.rent_exempt_min().ok()?)
}

/// ⭐ A-F359 — THE LOCK ID OF VAULT `from`'S SOLANA PART, derived by both vaults from the carve's slot alone
/// (`Node::rebalance_coin_seed`): the one leg a round moving the part names, and the giving custodian's lock on it (F4). `None`
/// without a slot.
#[must_use]
pub fn rebalance_leg_id(node: &Node, from: u32) -> Option<[u8; 32]> {
    let seed = node.rebalance_coin_seed(from, "SOL")?;
    Some(*blake3::Hasher::new_derive_key("musdm.sol.rebalance-leg.v1").update(&seed).finalize().as_bytes())
}

/// ⭐ A-F359 — THE REFERENCE KEY a move of vault `from`'s part carries: a read-only account named by no other move of either vault,
/// so the history of that one key lists the move for both (`SolRpc::signatures_for`). `None` without a slot.
#[must_use]
pub fn rebalance_ref(node: &Node, from: u32) -> Option<[u8; 32]> {
    let seed = node.rebalance_coin_seed(from, "SOL")?;
    Some(*blake3::Hasher::new_derive_key("musdm.sol.rebalance-ref.v1").update(&seed).finalize().as_bytes())
}

/// ⭐ A-F359 — THE MARK every part move names after its reference key: one fixed public account, so a part move is the one move of a
/// vault naming five accounts with the mark fourth. A payout's fourth of five is always a leg's reference key (a keyed hash under the
/// paying row's view seed: `sol::transfers_message` lists the recipients, then the references), a sweep names three accounts and a
/// hand-over three or six, so no other move of a vault reads as a part move.
#[must_use]
pub fn rebalance_mark() -> [u8; 32] {
    *blake3::Hasher::new_derive_key("musdm.sol.rebalance-mark.v1").finalize().as_bytes()
}

/// ⭐ A-F359 — A PART MOVE'S MESSAGE: the vault account `from` (its one signer and fee payer) pays `lamports` to the receiving vault's
/// account `to`, naming the part's reference key and [`rebalance_mark`] (`sol::noted_transfer_message`).
#[must_use]
pub fn part_message(from: &[u8; 32], to: &[u8; 32], lamports: u64, ref_key: &[u8; 32], blockhash: &[u8; 32]) -> Vec<u8> {
    crate::sol::noted_transfer_message(from, to, lamports, &[*ref_key, rebalance_mark()], blockhash)
}

/// ⭐ A-F359 — whether the finalized transaction `m` is shaped as a part move: one signer paying one other account, then the part's
/// reference key (`ref_key`, any when `None`), [`rebalance_mark`] and the System Program, nothing else.
#[must_use]
pub fn part_shaped(m: &crate::sol::SolMove, ref_key: Option<&[u8; 32]>) -> bool {
    let key = |i: usize| m.keys.get(i).and_then(|k| crate::sol::parse_address(k));
    m.signers == 1 && m.keys.len() == 5 && key(0) != key(1) && ref_key.is_none_or(|r| key(2) == Some(*r)) && key(3) == Some(rebalance_mark()) && m.keys[4] == crate::sol::system_program()
}

/// ⭐ A-F359 — vault `from`'s Solana part in lamports: the opening this custodian holds of the slot's SOL leg (the giver's carve, the
/// receiver's hand-off: one commitment); `None` without one, or for an empty part.
/// CHAIN-OBJECT: the carve's slot, its SOL leg's commitment opened by this custodian's own record of it.
fn part_lamports(node: &Node, from: u32) -> Option<u64> {
    let part = node.rebalance_part_held(from, crate::peg::SOL_PEG_ASSET_ID)?;
    u64::try_from(part.0).ok().filter(|l| *l > 0)
}

/// ⭐ A-F359 — WHAT THIS VAULT'S PART MOVE PAYS from its vault account `account`, on this node's own chain and source: `(the receiving
/// account, the part, the reference key)`. The receiving vault consented, by two thirds, to a key the chain records as its CURRENT
/// one (`Node::rebalance_send_key`), and its account on Solana receives exactly the part; the account keeps at least the rent minimum
/// after the part and the fee `fee` (Solana refuses a payer left below it, and keeps the fee), and the receiver holds the minimum
/// after (`move_lands`). `None` otherwise, or when the source does not answer.
fn part_payment(node: &Node, rpc: &SolRpc, coin: u32, account: &[u8; 32], fee: u64) -> Option<([u8; 32], u64, [u8; 32])> {
    let here = node.vault_here();
    let (key, lamports, ref_key, into) = (node.rebalance_send_key(here)?, part_lamports(node, here)?, rebalance_ref(node, here)?, node.peg().vault_part(here)?.into);
    let to = node.peg().vault_coin_key(into, key.since_tick, coin)?;
    let left = rpc.balance(&crate::sol::address(account), "finalized").ok()?.checked_sub(lamports)?.checked_sub(fee)?;
    (left >= rpc.rent_exempt_min().ok()? && move_lands(rpc, &to, lamports)?).then_some((to, lamports, ref_key))
}

/// ⭐ A-F334 — the rows no retire may take while a move this node knows of may still land in or leave them, or its fee is owed:
/// both rows each move it aggregated names (the one that signs it, the one it pays; ⭐ Codex REVIEW 2808dce1cf2758f7), and both of
/// each unbooked one (the booking judges both rows' recorded keys). A move whose receiver a first-format journal did not record
/// holds every row of the vault (`rows`). The moves this node never saw hold their rows by [`retire_views`].
#[must_use]
pub fn cost_rows(costs: &SolCosts, booked: impl Fn(&[u8; 32]) -> bool, rows: &[u64]) -> BTreeSet<u64> {
    let landed = costs.evidence.iter().filter(|(k, _)| !booked(k)).filter_map(|(_, e)| SolCost::decode(e)).flat_map(|e| [e.since_tick, e.to_since]);
    let owed = costs.pending.values().flat_map(|p| p.to_since.map_or_else(|| rows.to_vec(), |to| vec![to]).into_iter().chain([p.since_tick]));
    owed.chain(landed).collect()
}

/// ⭐ A-F334 (Codex REVIEW 1c0c0db03) — THE ONE RULE FOR WHICH REPLACED ROWS READ EMPTY, from each row's own reading (`own`: `None`
/// for a row with no SOL key, which neither gives nor receives SOL), oldest row first. A move pays only the row its signers know
/// current, never older than the row it leaves, so a row whose moves are not all accounted for (not empty) may have paid any newer
/// row: every newer row with a SOL key reads not empty either. Retires go oldest first.
#[must_use]
pub fn retire_views(own: &[(u64, Option<bool>)]) -> BTreeMap<u64, bool> {
    let mut sorted = own.to_vec();
    sorted.sort_by_key(|(since, _)| *since);
    let mut clear = true;
    sorted
        .into_iter()
        .map(|(since, empty)| {
            clear &= empty.unwrap_or(true);
            (since, empty.is_some_and(|e| e && clear))
        })
        .collect()
}

/// The message a round signs: the vault account paying the legs, each transfer carrying its leg's reference key (A-F319 v13, the
/// leg's tag under the row's view seed `seed`), or a deposit account moving `sweep_lamports` to the vault. `vault_account` is the
/// CURRENT row's (it pays every burn and receives every move); `group` is the key of the row that signs (`r.since_tick`): a deposit
/// account is derived from the key of the row it was minted under, and ⭐ A-F334 a replaced row hands its own vault account (its
/// group key) whole to the current one ([`handover_message`], under the current row's view seed `next`); a payout's is
/// [`payout_message`] (`named`: the vault account of the replaced row it names, if any).
/// CACHE-ONLY: the bytes a vault's threshold signature is made over, from this signer's own book; it moves no chain state.
#[must_use]
pub fn message_of(book: &SolBook, r: &Round, vault_account: &[u8; 32], group: &VerifyingKey, seed: &[u8; 32], next: Option<&[u8; 32]>, named: Option<&[u8; 32]>) -> Option<Vec<u8>> {
    match r.source {
        None if !r.legs.is_empty() => payout_message(book, r, vault_account, seed, named),
        None => handover_message(r, vault_account, group, seed, next),
        Some(tag) => {
            let from = frost_sol::deposit_account(group, &tag)?;
            (r.sweep_lamports > 0).then(|| crate::sol::transfers_message(&from, &[(*vault_account, r.sweep_lamports)], &[], &r.blockhash))
        }
    }
}

/// A PAYOUT'S MESSAGE: the vault account `vault_account` pays the book's legs, each transfer carrying its leg's reference key (A-F319
/// v13, the leg's tag under the paying row's view seed `seed`). ⭐ A-F339 v4: a payout that names a replaced row (`r.names`, its
/// vault account `named`) also carries the paying row's find key and that row's archive (`sol::payouts_naming_message`), so the find
/// key's history names a row that left by no hand-over of its own; `None` when it names one and `named` is not given.
fn payout_message(book: &SolBook, r: &Round, vault_account: &[u8; 32], seed: &[u8; 32], named: Option<&[u8; 32]>) -> Option<Vec<u8>> {
    // CACHE-ONLY: a key each signer derives from its own view seed and the leg; it moves no chain state, only marks the payment
    let refs: Vec<[u8; 32]> = r.legs.iter().map(|nf| crate::node_files::payout_tag(seed, nf)).collect();
    let pays = payouts_of(book, &r.legs, r.fee)?;
    match (r.names, r.archive) {
        (None, _) => Some(crate::sol::transfers_message(vault_account, &pays, &refs, &r.blockhash)),
        (Some(_), Some([lo, hi])) => Some(crate::sol::payouts_naming_message(vault_account, &pays, &refs, named?, &[archive_find_key(vault_account), lo, hi], &r.blockhash)),
        (Some(_), None) => None,
    }
}

/// ⭐ A-F339 v2 — A REPLACED ROW'S HAND-OVER: its own vault account (its group key `group`, view seed `seed`) moving
/// `r.sweep_lamports` whole to the current row's account `vault_account`, carrying the current row's find key
/// ([`archive_find_key`]) and the giving row's archive ([`signed_archive`]), or nothing when the round carries none. `None` for an
/// empty move, the current account moving into itself, or an archive this signer will not sign.
#[must_use]
pub fn handover_message(r: &Round, vault_account: &[u8; 32], group: &VerifyingKey, seed: &[u8; 32], next: Option<&[u8; 32]>) -> Option<Vec<u8>> {
    let from = frost_sol::vault_account(group)?;
    if r.sweep_lamports == 0 || from == *vault_account {
        return None;
    }
    Some(match signed_archive(r, &from, seed, next)? {
        Some([lo, hi]) => crate::sol::noted_transfer_message(&from, vault_account, r.sweep_lamports, &[archive_find_key(vault_account), lo, hi], &r.blockhash),
        None => crate::sol::transfers_message(&from, &[(*vault_account, r.sweep_lamports)], &[], &r.blockhash),
    })
}

/// ⭐ A-F339 v2 — THE ARCHIVE A SIGNER OF A HAND-OVER FROM ACCOUNT `from` (view seed `seed`) SIGNS: holding the current row's view
/// seed `next`, it forms the archive itself and signs only a round carrying exactly it; without `next` (a member of the giving row
/// only, ⭐ A-F336's case) it cannot open one and signs what the round carries, the giving row's own word either way. `Some(None)`:
/// no archive (a proposer holding no `next` formed none); `None`: this signer refuses the round.
fn signed_archive(r: &Round, from: &[u8; 32], seed: &[u8; 32], next: Option<&[u8; 32]>) -> Option<Option<[[u8; 32]; 2]>> {
    match next {
        Some(next) => {
            let own = archive_halves(&crate::node_files::row_archive(next, from, seed, r.since_tick));
            (r.archive == Some(own)).then_some(r.archive)
        }
        None => Some(r.archive),
    }
}

/// ⭐ A-F339 v2 — the archive the proposer of a hand-over from row `since` (vault account `from`) into its current row `k` forms: the
/// giving row's view seed and start tick under the current row's view seed. `None` when this node holds either seed no longer.
fn proposed_archive(k: &Dest, vault: u32, since: u64, from: &[u8; 32]) -> Option<[[u8; 32]; 2]> {
    let next = crate::frost_lane::view_seed(k.vault, k.since_tick, k.coin)?;
    let seed = crate::frost_lane::view_seed(vault, since, k.coin)?;
    Some(archive_halves(&crate::node_files::row_archive(&next, from, &seed, since)))
}

fn archive_halves(a: &[u8; crate::node_files::ROW_ARCHIVE_BYTES]) -> [[u8; 32]; 2] {
    let mut out = [[0u8; 32]; 2];
    out[0].copy_from_slice(&a[..32]);
    out[1].copy_from_slice(&a[32..]);
    out
}

/// ⭐ A-F339 v2 — THE FIND KEY of the hand-overs into the row whose vault account is `account`: a read-only account each carries, so
/// one key's history lists them (`SolRpc::signatures_for`) without reading the row's whole account history. A public derivation: a
/// hand-over is a public transfer between two of the vault's accounts already; what it carries is sealed ([`archived_handover`]).
/// CACHE-ONLY: a derivation from a public key; it moves no chain state.
#[must_use]
pub fn archive_find_key(account: &[u8; 32]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key("musdm.sol.row-archive.find.v1").update(account).finalize().as_bytes()
}

/// ⭐ A-F339 v2 — the giving account, view seed and start tick a finalized move `m` hands to the row whose account is `to` and whose
/// view seed is `next`: one signer, the giving account paying `to`, the receiving row's find key and an archive that opens under
/// `next` for that giver, and the System Program. `None` for anything else. Its content is the giving row's own word only when the
/// chain booked `m` as that row's move (the walk's check, `SolPayoutLane::walk_archives`).
#[must_use]
pub fn archived_handover(m: &crate::sol::SolMove, to: &[u8; 32], next: &[u8; 32]) -> Option<([u8; 32], [u8; 32], u64)> {
    let key = |i: usize| m.keys.get(i).and_then(|k| crate::sol::parse_address(k));
    if m.signers != 1 || m.keys.len() != 6 || key(1)? != *to || key(2)? != archive_find_key(to) || m.keys[5] != crate::sol::system_program() {
        return None;
    }
    let giver = key(0)?;
    let (seed, since) = crate::node_files::open_row_archive(next, &giver, &[key(3)?, key(4)?].concat())?;
    (giver != *to).then_some((giver, seed, since))
}

/// ⭐ A-F339 v4 — the named account, view seed and start tick a finalized PAYOUT `m` of the row whose vault account is `at` (view
/// seed `next`) names ([`payout_message`]): one signer, `at` paying, then, before the System Program, `at`'s find key and an archive
/// that opens under `next` for one of the accounts the payout pays. `None` for anything else. Signed by `at`'s own key, it is that
/// row's own word, as a hand-over is its giving row's.
#[must_use]
pub fn archived_notice(m: &crate::sol::SolMove, at: &[u8; 32], next: &[u8; 32]) -> Option<([u8; 32], [u8; 32], u64)> {
    let key = |i: usize| m.keys.get(i).and_then(|k| crate::sol::parse_address(k));
    let n = m.keys.len();
    if m.signers != 1 || n < 7 || key(0)? != *at || key(n - 4)? != archive_find_key(at) || m.keys[n - 1] != crate::sol::system_program() {
        return None;
    }
    let archive = [key(n - 3)?, key(n - 2)?].concat();
    (1..n - 4).filter_map(key).filter(|named| named != at).find_map(|named| crate::node_files::open_row_archive(next, &named, &archive).map(|(seed, since)| (named, seed, since)))
}

/// ⭐ A-F339 v4 — WHETHER THE FINALIZED MOVE `m` NAMES THE REPLACED ROW `since` (vault account `account`) where a walk can read it
/// again once the chain retires it: its own hand-over into a live row of the vault carrying an archive of it that opens under that
/// row's view seed ([`archived_handover`]), or a payout of a live row carrying one under the paying row's ([`archived_notice`]). Only
/// rows this node holds the view seed of are read; another node holding it judges the same move the same way.
/// CACHE-ONLY: a reading of this node's own source; it decides only what this custodian signs (a retire, `replaced_empty`).
fn names_row(node: &Node, coin: u32, m: &crate::sol::SolMove, since: u64, account: &[u8; 32]) -> bool {
    let vault = node.vault_here();
    node.peg().vault_keys(vault).iter().filter(|r| r.since_tick != since).any(|r| {
        let (Some(at), Some(seed)) = (node.peg().vault_coin_key(vault, r.since_tick, coin), crate::frost_lane::view_seed(vault, r.since_tick, coin)) else { return false };
        archived_handover(m, &at, &seed).or_else(|| archived_notice(m, &at, &seed)).is_some_and(|(giver, _, s)| giver == *account && s == since)
    })
}

/// ⭐ A-F339 v4 — WHETHER THE FINALIZED MOVE `m` INTO ROW `since` (vault account `account`) CARRIES ANOTHER ROW'S NAME under that
/// row's find key: a hand-over into it whose archive opens under the row's view seed ([`archived_handover`]). A walk reaches the
/// giver only through this row, so the row must itself be named before it reads empty, as a row that paid out must. Where this node
/// holds the row's view seed no longer, any move carrying the row's find key counts: this node cannot tell a true archive from
/// another, so it waits for the naming rather than read a row empty that may be the only way to a payer.
/// CACHE-ONLY: a reading of this node's own source; it decides only what this custodian signs (a retire, `replaced_empty`).
fn carries_name(node: &Node, coin: u32, m: &crate::sol::SolMove, since: u64, account: &[u8; 32]) -> bool {
    match crate::frost_lane::view_seed(node.vault_here(), since, coin) {
        Some(seed) => archived_handover(m, account, &seed).is_some(),
        None => m.keys.iter().any(|k| crate::sol::parse_address(k) == Some(archive_find_key(account))),
    }
}

/// ⭐ A-F339 v4 — THE REPLACED ROW A PAYOUT `r` NAMES, as this signer judges it: `Some(None)` when it names none; `Some(Some(that
/// row's vault account))` when it names a row the chain records as replaced, other than the paying row, and carries the archive this
/// signer forms itself from both rows' view seeds; a signer holding either seed no longer signs it as proposed, the paying row's own
/// word (as a member of a giving row only signs a hand-over's, `signed_archive`). `None`: refused.
/// CACHE-ONLY: decides only what this custodian signs.
fn judged_naming(node: &Node, r: &Round) -> Option<Option<[u8; 32]>> {
    let Some(named) = r.names else { return Some(None) };
    let replaced = node.peg().vault_keys(r.vault).iter().any(|row| row.since_tick == named && row.replaced_tick.is_some());
    let account = node.peg().vault_coin_key(r.vault, named, r.coin).filter(|_| replaced && named != r.since_tick)?;
    let formed = match (crate::frost_lane::view_seed(r.vault, r.since_tick, r.coin), crate::frost_lane::view_seed(r.vault, named, r.coin)) {
        (Some(next), Some(seed)) => Some(archive_halves(&crate::node_files::row_archive(&next, &account, &seed, named))),
        _ => None,
    };
    (formed.is_none() || formed == r.archive).then_some(Some(account))
}

fn book_path() -> PathBuf {
    crate::persist::state_dir().join(format!("sol-book-{}.bin", crate::persist::lane_file_tag()))
}

struct Slot {
    round: Round,
    since_ms: u64,
    sent: Option<String>,
}

#[cfg(all(test, feature = "pins-harness"))]
#[derive(Clone, PartialEq, Eq)]
pub struct FinalSale {
    pub round: [u8; 32],
    pub burn: [u8; 32],
    pub recipient: [u8; 32],
    pub lamports: u64,
    pub signature: String,
    pub slot: u64,
}

// The wallet case stages a single sale in a fresh vault. Require the
// actual signed round and compute its credit before deleting its debt.
#[cfg(all(test, feature = "pins-harness"))]
fn settled_sale(book: &SolBook, round: [u8; 32], legs: &[[u8; 32]], fee: u64, signature: &str, slot: u64) -> Option<FinalSale> {
    let [burn] = legs else { return None };
    if signature.is_empty() || fee != FEE_PER_SIGNATURE || slot == 0 { return None; }
    let (recipient, lamports) = payouts_of(book, legs, fee)?.pop()?;
    Some(FinalSale { round, burn: *burn, recipient, lamports, signature: signature.to_owned(), slot })
}

/// The lane.
pub struct SolPayoutLane {
    // One in-memory observation for single-sale wallet simulations. No
    // effect on the book, the settlement decision or the node's disk.
    #[cfg(all(test, feature = "pins-harness"))]
    pub final_sale: Option<FinalSale>,
    book: SolBook,
    slots: BTreeMap<[u8; 32], Slot>,
    /// this node's round-1 nonces, by (round, slot): made once, used once, dropped after its share
    nonces: BTreeMap<([u8; 32], u16), round1::SigningNonces>,
    last_poll_ms: u64,
    /// A-F319 — CACHE-ONLY: the settlement floor (`node_files::SettleFloor`): the slot this node's own source showed its last
    /// settled round final at; the vault's solvency reading asks for a slot no lower (`minContextSlot`). Kept beside the book,
    /// written before it, with the signature each owed leg's payment is followed by and where the search for each released leg's
    /// tagged payment resumes (a released leg stays owed until this node's own source shows its payment: v12 by that id, v13 by
    /// its reference key, `Self::locate`); unknown (HELD) only when its record is missing. It decides only this node's own
    /// issuance hold.
    floor: crate::node_files::SettleFloor,
    /// A-F319 — CACHE-ONLY: the signature id of each live round this node aggregated, sent by it or not (RAM only): FROST
    /// aggregation is deterministic, so it is the id of the transaction whoever sends it, and this node settles that round by its
    /// own source like a round it sent (Codex REVIEW of d72f2b0ff: recovery without sending)
    known: BTreeMap<[u8; 32], String>,
    /// A-F319 v13 — CACHE-ONLY: the released leg this node last searched for (RAM): the next poll searches the ones after it, so no
    /// leg waits behind others whose payments this source does not show yet
    locate_from: Option<[u8; 32]>,
    /// ⭐ A-F340 — each booked burn's set nullifier, beside the book (`node_files::BurnTags`): a burn an adopt abandoned is dormant.
    /// O1-FOOTPRINT-REVIEWED: one tag per leg the book holds, the others dropped at each write
    tags: crate::node_files::BurnTags,
    /// ⭐ A-F335 — CACHE-ONLY: the sweeps and hand-overs whose fee the chain has not booked yet (`SolCosts`, its own file)
    /// O1-FOOTPRINT-REVIEWED: one round in flight at a time (`tick`), and each landed move until its booking (a few polls)
    costs: SolCosts,
    /// ⭐ A-F334 (Codex REVIEW 1c0c0db03) — CACHE-ONLY: how far this node has accounted for what each replaced row's vault account
    /// (`None`) and each swept deposit's account paid (`Self::walk`), RAM only: a restart accounts for it again from the newest.
    /// O1-FOOTPRINT-REVIEWED: one entry per replaced row and per booked deposit not in a live round, pruned every poll.
    walks: BTreeMap<(u64, Option<[u8; 32]>), Walk>,
    /// ⭐ A-F334 — CACHE-ONLY: the deposit the last poll walked last: the next poll's deposit walks start after it (`walk_idle`)
    /// O1-FOOTPRINT-REVIEWED: one tag, RAM only.
    deposit_walk_from: Option<[u8; 32]>,
    /// ⭐ A-F339 — CACHE-ONLY: the rows a released leg may have been paid from, beside the book (`node_files::PayerRows`): the live
    /// rows, and a retired one while a leg burned before its retirement is owed.
    /// O1-FOOTPRINT-REVIEWED: the vault's live rows and the retired rows a leg the book still owes may have been paid from
    payers: crate::node_files::PayerRows,
    /// ⭐ A-F339 v2 — CACHE-ONLY: how far each searched row's history of incoming hand-overs has been read (`walk_archives`), by the
    /// row's account. RAM only: a restart reads each again once.
    /// O1-FOOTPRINT-REVIEWED: one entry a row this node searches, pruned to them at every walk
    archive_walks: BTreeMap<[u8; 32], ArchiveWalk>,
    /// ⭐ A-F339 v2 — CACHE-ONLY: the searched row the next walk step reads (each step one row, in turn)
    /// O1-FOOTPRINT-REVIEWED: one counter, RAM only
    archive_at: usize,
    /// ⭐ A-F339 v3 — CACHE-ONLY: by a searched row's vault account, the legs whose search read that row to its end this lap
    /// (`row_searched`); a trail row is passed on once every leg not found has (`slide_trail`). RAM only: a restart searches again.
    /// O1-FOOTPRINT-REVIEWED: the rows searched (the live ones and at most `PAYER_TRAIL_MAX` more), each with legs the book owes
    passed: BTreeMap<String, BTreeSet<[u8; 32]>>,
    /// ⭐ A-F351 — the deposits this node saw swept for good whose release the chain still owes (`node_files::SweptDeposits`)
    /// O1-FOOTPRINT-REVIEWED: one id per swept deposit until its release is applied (deposits in flight)
    swept: crate::node_files::SweptDeposits,
    /// ⭐ A-F339 v3 — CACHE-ONLY: a leg's search went past the oldest row it could reach this lap (`row_searched`); the next lap learns
    /// every row again from the live ones (`slide_trail`).
    /// O1-FOOTPRINT-REVIEWED: one flag, RAM only
    lapped: bool,
    /// ⭐ A-F358 — CACHE-ONLY: what a poll of this node's own source showed its vault holding, in lamports, with that poll's time
    /// ([`Self::coins_seen`] answers only for the latest poll). O1-FOOTPRINT-REVIEWED: one figure, RAM only
    seen: Option<(u64, u128)>,
    /// ⭐ A-F359 — CACHE-ONLY: the rounds in `slots` (by id) that move this vault's Solana part, RAM only: they settle apart, never as
    /// a payout ([`Self::settle_part_moves`]), and are recorded as a move whose fee the vault owes ([`Self::record_id`]).
    /// O1-FOOTPRINT-REVIEWED: at most the rounds in `slots`
    parts: BTreeSet<[u8; 32]>,
    /// ⭐ A-F359 — each round of this vault's part this custodian committed to, by the part's lock id: `round id → its blockhash`, in its
    /// own file, written before the commitment, so after a restart it can still show each one dead ([`Self::release_dead_part`]).
    /// O1-FOOTPRINT-REVIEWED: one part of this vault at a time, its rounds until it moved, they died or its slot closed
    part_rounds: BTreeMap<[u8; 32], BTreeMap<[u8; 32], [u8; 32]>>,
    /// ⭐ A-F359 — CACHE-ONLY: where each search of a part's reference key stands, by the part's lock id (RAM only)
    /// O1-FOOTPRINT-REVIEWED: the parts this vault gives or receives (a few), pruned with their slots
    part_scans: BTreeMap<[u8; 32], PartScan>,
    /// ⭐ A-F359 — CACHE-ONLY: the parts for this vault whose coins this custodian's own source showed arrive ([`Self::rebalance_arrived`])
    /// O1-FOOTPRINT-REVIEWED: the slots naming this vault (a few), pruned with them
    rebalance_seen: BTreeSet<[u8; 32]>,
}

/// ⭐ A-F359 — where the search of one part's reference key history stands ([`SolPayoutLane::scan_part`]): each pass reads it newest
/// first, its pages asked no lower than the slot `context`, down to where the last whole pass started (`upto`) or to its start.
#[derive(Clone, Debug, Default)]
pub struct PartScan {
    running: bool,
    context: u64,
    top: Option<String>,
    cursor: Option<String>,
    upto: Option<String>,
    /// the `context` of the last whole pass: nothing it read was the move
    whole: Option<u64>,
    /// the move the search found (its signature): final, it stays found
    found: Option<String>,
    /// each blockhash of the part's rounds this node saw past, with the slot its source first answered that at (a blockhash once
    /// past stays past; asked again, a source answers a later slot)
    dead: BTreeMap<[u8; 32], u64>,
}

/// The pages of a part's reference key history one poll reads ([`SolPayoutLane::scan_part`]).
pub const PART_SCAN_PAGES: usize = 4;

fn part_rounds_path() -> PathBuf {
    crate::persist::state_dir().join(format!("sol-parts-{}.bin", crate::persist::lane_file_tag()))
}

/// ⭐ A-F339 v2 — how far one row's history of incoming hand-overs has been read: `done`, the newest signature a finished pass read
/// through; while a pass runs, `top` (the newest it started from) and `before` (where it resumes). Each signature is read once.
/// ⭐ A-F339 v3: `whole` once a pass has read the history to its end with every row it names kept, so the rows that handed over into
/// this one are learned.
#[derive(Debug, Default, Clone)]
pub struct ArchiveWalk {
    done: Option<String>,
    top: Option<String>,
    before: Option<String>,
    whole: bool,
}

/// Where the walk over one account's history stands (`SolPayoutLane::walk`).
#[derive(Clone, Debug, Default)]
struct Walk {
    /// the newest signature (and its slot) the last whole walk started from: everything it paid at or below it is accounted for
    upto: Option<(String, u64)>,
    /// the newest signature (and its slot) of the walk under way
    top: Option<(String, u64)>,
    /// the signature the walk under way resumes below
    cursor: Option<String>,
    /// accounted for AS OF THIS POLL: this poll's page from the newest reached `upto` (or a payment, or the history's start)
    whole: bool,
    /// ⭐ A-F339 v4 — a row's account only: some move this walk read names the row where a walk can learn it again (`names_row`)
    named: bool,
    /// ⭐ A-F339 v4 — a row's account only: this walk reached a payment the account paid (it paid out: a leg may need it searched),
    /// or a move into it carrying another row's name (`carries_name`: a walk reaches that row only through this one)
    paid: bool,
}

impl Default for SolPayoutLane {
    fn default() -> Self {
        Self::new()
    }
}

/// What this node knows of its vault's key for a coin: the row, the group key, the vault account, its kept key packages.
struct Keys {
    vault: u32,
    coin: u32,
    since_tick: u64,
    group: VerifyingKey,
    account: [u8; 32],
    public: keys::PublicKeyPackage,
    mine: BTreeMap<u16, keys::KeyPackage>,
    min: u16,
    /// the row's view seed (A-F319 v13: each transfer's reference key, `node_files::payout_tag`)
    seed: [u8; 32],
}

/// ⭐ A-F336 — the current row's public part: the row every move pays into (a round's `to_since`) and its vault account, both chain
/// data. No key is needed, so a node that keeps only a replaced row's packages (a seat that left the set at the rotation) still
/// judges, signs and sends that row's sweeps and hand-over into the current row.
struct Dest {
    vault: u32,
    coin: u32,
    since_tick: u64,
    account: [u8; 32],
}

/// ⭐ R7, COINS FIRST (A-F358) — the row every move of this node's vault pays into: the current row of the vault that holds its coins
/// ([`Node::vault_coins_to`]): its own, and while its merge is due the RECEIVING vault's, so every sweep and hand-over then sends the
/// vault's SOL where its ledgers will go, before they do.
fn dest_of(node: &Node, coin: u32) -> Option<Dest> {
    let vault = node.vault_coins_to(node.vault_here());
    let since_tick = node.peg().vault_key_current(vault)?.since_tick;
    Some(Dest { vault, coin, since_tick, account: node.peg().vault_coin_key(vault, since_tick, coin)? })
}

/// ⭐ A-F334 / R7 (A-F358) — WHETHER ROW `since` OF VAULT `vault` GIVES: hands its whole vault account over to `cur` ([`dest_of`])
/// and pays no burn. A row the chain replaced; and while the vault's merge is due every row of it, the current one too (`cur` is
/// then the receiving vault's current row). The one rule the proposer and every signer read.
fn gives(node: &Node, vault: u32, since: u64, cur: &Dest) -> bool {
    let replaced = || node.peg().vault_keys(vault).iter().any(|row| row.since_tick == since && row.replaced_tick.is_some());
    (vault, since) != (cur.vault, cur.since_tick) && (cur.vault != vault || replaced())
}

/// ⭐ R7, COINS FIRST (A-F358) — the vaults whose live rows a move of vault `vault`'s own coins may pay into: its own, and while its
/// merge is due the receiving vault. A move judged before the merge came due (into its own vault) is still judged the same after.
fn dest_vaults(node: &Node, vault: u32) -> [u32; 2] {
    [vault, node.vault_coins_to(vault)]
}

/// ⭐ A-F336 — whether this node keeps packages of any live row of its vault: the lane runs on such a node only.
/// O1-INFINITY-REVIEWED: the live rows only (a replaced row retires once it reads empty)
fn keeps_a_row(node: &Node, frost: &crate::frost_lane::FrostLane, coin: u32) -> bool {
    let vault = node.vault_here();
    node.peg().vault_keys(vault).iter().any(|r| frost.kept(vault, r.since_tick, coin).is_some())
}

/// ⭐ A-F334 — what this node knows of the key of its vault's row `since_tick` (any live row: a replaced row signs its own deposits'
/// sweeps and the hand-over of its own vault account), or `None` when it keeps no packages of that key.
fn keys_at(node: &Node, frost: &crate::frost_lane::FrostLane, coin: u32, since_tick: u64) -> Option<Keys> {
    let vault = node.vault_here();
    let row = node.peg().vault_keys(vault).iter().find(|r| r.since_tick == since_tick)?;
    let recorded = node.peg().vault_coin_key(vault, row.since_tick, coin)?;
    let kept = frost.kept(vault, row.since_tick, coin)?;
    if kept.group != recorded {
        return None; // this node's packages are not of the key the chain recorded
    }
    let seed = crate::frost_lane::view_seed(vault, row.since_tick, coin)?;
    let public = keys::PublicKeyPackage::deserialize(&kept.public).ok()?;
    let group = *public.verifying_key();
    let mine = kept.slots.iter().filter_map(|(s, b)| Some((*s, keys::KeyPackage::deserialize(b).ok()?))).collect();
    let (_, min) = crate::frost_lane::slots_of(row)?;
    Some(Keys { vault, coin, since_tick: row.since_tick, group, account: recorded, public, mine, min, seed })
}

/// ⭐ A-F319 v13 / A-F339 — this node's vault's live rows a released leg's payment may have been signed under, as `(start tick, coin
/// key, view seed)`: every live row whose coin key the chain recorded and whose view seed this node holds (generated with the row,
/// or carried to it by the row's threshold, `frost_lane::vouch`).
/// O1-INFINITY-REVIEWED: the vault's live rows (make before break: a few)
fn live_payers(node: &Node, coin: u32) -> Vec<(u64, [u8; 32], [u8; 32])> {
    let vault = node.vault_here();
    node.peg()
        .vault_keys(vault)
        .iter()
        .filter_map(|k| Some((k.since_tick, node.peg().vault_coin_key(vault, k.since_tick, coin)?, crate::frost_lane::view_seed(vault, k.since_tick, coin)?)))
        .collect()
}

/// ⭐ A-F359 — the vault accounts (Base58) of vault `vault`'s live rows for `coin`: the signers of its part moves, and where a part
/// for it arrives.
/// O1-INFINITY-REVIEWED: the vault's live rows (make before break: a few)
fn rows_of(node: &Node, vault: u32, coin: u32) -> BTreeSet<String> {
    node.peg().vault_keys(vault).iter().filter_map(|r| node.peg().vault_coin_key(vault, r.since_tick, coin)).map(|a| crate::sol::address(&a)).collect()
}

/// The reserve fixture reads public payer accounts from the live vault
/// rows on each peer independently. No wallet assertion supplies the payer.
#[cfg(all(test, feature = "pins-harness"))]
pub fn observes_reserve_account(node: &Node, payer: &str) -> bool {
    rows_of(node, node.vault_here(), crate::peg::COIN_SOL_ASSET_ID).contains(payer)
}

// Build the per-call context only when the local participant and the source
// are present. Every active call reloads it against the current vault row.
fn prepare_inputs<S, R, K>(signer: Option<S>, source: impl FnOnce() -> Option<R>, load: impl FnOnce() -> Option<K>) -> Option<(K, R, S)> {
    let signer = signer?;
    let rpc = source()?;
    Some((load()?, rpc, signer))
}

impl SolPayoutLane {
    #[must_use]
    pub fn new() -> Self {
        let book = crate::keystore::read_key_file(&book_path()).ok().and_then(|b| crate::chain_object::decode_exact(&b)).unwrap_or_default();
        SolPayoutLane {
            #[cfg(all(test, feature = "pins-harness"))]
            final_sale: None,
            book,
            slots: BTreeMap::new(),
            nonces: BTreeMap::new(),
            last_poll_ms: 0,
            floor: crate::node_files::SettleFloor::open(&book_path()),
            known: BTreeMap::new(),
            locate_from: None,
            tags: crate::node_files::BurnTags::open(&book_path()),
            costs: crate::keystore::read_key_file(&costs_path()).ok().and_then(|b| SolCosts::read(&b)).unwrap_or_default(),
            walks: BTreeMap::new(),
            deposit_walk_from: None,
            payers: crate::node_files::PayerRows::open(&book_path()),
            archive_walks: BTreeMap::new(),
            archive_at: 0,
            passed: BTreeMap::new(),
            lapped: false,
            seen: None,
            swept: crate::node_files::SweptDeposits::open(&book_path()),
            parts: BTreeSet::new(),
            part_rounds: crate::keystore::read_key_file(&part_rounds_path()).ok().and_then(|b| crate::chain_object::decode_exact(&b)).unwrap_or_default(),
            part_scans: BTreeMap::new(),
            rebalance_seen: BTreeSet::new(),
        }
    }

    /// ⭐ A-F359 — the part rounds' file; `false` when it was not written (the round is then not committed to).
    fn save_part_rounds(&self) -> bool {
        match postcard::to_allocvec(&self.part_rounds).map_err(|e| e.to_string()).and_then(|b| crate::keystore::write_key_file(&part_rounds_path(), &b).map_err(|e| e.to_string())) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("[sol-payout] ⛔ the SOL part rounds file was not written: {e}");
                false
            }
        }
    }

    fn save_costs(&self) -> bool {
        match self.costs.encode().ok_or_else(|| "the costs record did not encode".to_string()).and_then(|b| crate::keystore::write_key_file(&costs_path(), &b).map_err(|e| e.to_string())) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("[sol-payout] ⛔ the SOL costs file was not written: {e}");
                false
            }
        }
    }

    fn save(&mut self) {
        // A-F319: the floor first; a book that dropped an obligation is never written without the floor that covers it
        if !self.floor.write_before_book(&book_path()) {
            eprintln!("[sol-payout] ⛔ the SOL settlement floor was not written: the book stays as it was on disk");
            return;
        }
        // A-F340: the tags next (a leg written without its tag is only counted owed, never dormant)
        let obligations = &self.book.obligations;
        if !self.tags.write_before_book(&book_path(), |k| obligations.contains_key(k)) {
            eprintln!("[sol-payout] ⛔ the SOL burn tags were not written: a leg booked now stays counted owed");
        }
        if let Ok(bytes) = postcard::to_allocvec(&self.book) {
            if let Err(e) = self.floor.write_book(&book_path(), &bytes) {
                eprintln!("[sol-payout] ⛔ the SOL book was not written: {e}");
            }
        }
    }

    /// ⭐ A-F342 — OWED, the hand-over: the burns a signing round names (empty for bytes that are not one round, and for a
    /// replaced row's hand-over), which the runtime checks this custodian's legs against before the round is judged
    /// (`btc_payout::PayoutLane::note_leg_wanted`), as it does a Monero round's.
    #[must_use]
    pub fn legs_named(bytes: &[u8]) -> Vec<[u8; 32]> {
        Round::decode(bytes).map(|r| r.legs).unwrap_or_default()
    }

    /// ⭐ A-F342 — OWED, the hand-over: does this lane's book hold the obligation of the burn `nf`?
    #[must_use]
    pub fn holds_leg(&self, nf: &[u8; 32]) -> bool {
        self.book.obligations.contains_key(nf)
    }

    /// A burn owed in SOL, handed across by the Bitcoin lane; `tag` is the set nullifier of the burn it pays (A-F340).
    #[allow(clippy::too_many_arguments)]
    pub fn book_obligation(&mut self, node: &Node, nf: [u8; 32], release_lamports: u64, redeem_to: String, burn_height: u64, pay_after: u64, tag: [u8; 32]) {
        // CACHE-ONLY: owed by the chain and not paid by this custodian (`Node::payout_owed_here`): a block window read again after a
        // restart never books a burn whose payout this custodian watched confirm (A-F375)
        if release_lamports == 0 || !node.payout_owed_here(&nf) || crate::sol::parse_address(&redeem_to).is_none() {
            return;
        }
        self.book.obligations.entry(nf).or_insert(SolObligation { release_lamports, redeem_to, burn_height, pay_after });
        self.note_beside_book(node, nf, tag);
        self.save();
        // DB-375: the nullifier is not logged
        eprintln!("[sol-payout] obligation booked ({release_lamports} lamports, height {burn_height})");
    }

    /// What this node notes beside its book for a leg it books: its burn's set nullifier `tag` (`node_files::BurnTags`) and ⭐ A-F339
    /// v2 the vault's newest row now (`node_files::PayerRows::note_floor`): the row that pays it is that one or a later one.
    fn note_beside_book(&mut self, node: &Node, nf: [u8; 32], tag: [u8; 32]) {
        self.tags.note(nf, tag);
        self.payers.note_floor(&book_path(), nf, crate::node_files::newest_row(node));
    }

    /// A minted deposit to sweep, booked only when its tag re-derives its account under the recorded key of one of the vault's rows.
    pub fn note_deposit(&mut self, node: &Node, coin: u32, address: &str, d_blind: &crate::spend_frontier::Digest4) {
        let Some(at) = crate::sol::parse_address(address) else { return };
        let tag = crate::eth_vault::deposit_tag(&crate::spend_frontier::digest_to_lane_bytes(d_blind));
        let vault = node.vault_here();
        for k in node.peg().vault_keys(vault) {
            let Some(g) = node.peg().vault_coin_key(vault, k.since_tick, coin).and_then(|g| VerifyingKey::deserialize(&g).ok()) else { continue };
            if frost_sol::deposit_account(&g, &tag) == Some(at) {
                self.book.deposits.insert(tag, (k.since_tick, at));
                self.save();
                return;
            }
        }
    }

    /// Owed, from a final block, past its pay-after. ⭐ A-F375: owed by THIS custodian ([`Node::payout_owed_here`]): a burn whose
    /// release it queued is paid, until the chain folds it, through a restart too. The proposer and every co-signer read it.
    /// CACHE-ONLY: the chain's owed book less this custodian's own kept releases; it decides only this lane's proposal and signature.
    fn payable(&self, node: &Node, nf: &[u8; 32]) -> bool {
        self.book.obligations.get(nf).is_some_and(|ob| node.payout_owed_here(nf) && ob.burn_height <= node.payout_final_height() && ob.pay_after <= node.payout_final_time_ms())
    }

    fn am_proposer(node: &Node) -> bool {
        let Some(me) = node.custodian_id() else { return false };
        let ids = node.custody_set_here();
        !ids.is_empty() && ids[(node.payout_final_time_ms() / crate::btc_payout::PROPOSER_SLOT_MS) as usize % ids.len()] == me
    }

    /// Judge a round on this node's own book, chain and source: the message it would sign, or `None`. `k` is the key of the row that
    /// signs (`r.since_tick`), `cur` the current row's (it pays every burn and receives every move). ⭐ A-F334: only the current row
    /// pays burns; a replaced row signs only its own deposits' sweeps and the hand-over of its own vault account, whole.
    fn judge(&self, r: &Round, node: &Node, k: &Keys, cur: &Dest, rpc: &SolRpc) -> Option<Vec<u8>> {
        // a round pays only into the row this node knows current (`to_since`, Codex REVIEW 2808dce1cf2758f7)
        if r.vault != k.vault || r.since_tick != k.since_tick || r.coin != k.coin || node.vault_coins_to(k.vault) != cur.vault || r.to_since != cur.since_tick || r.fee > FEE_PER_SIGNATURE.saturating_mul(crate::btc_payout::FEE_CEIL_MULTIPLE) {
            return None;
        }
        let handing = (k.vault, r.since_tick) != (cur.vault, cur.since_tick);
        if handing && (!gives(node, k.vault, r.since_tick, cur) || !r.legs.is_empty()) {
            return None;
        }
        if !rpc.blockhash_valid(&r.blockhash).ok()? {
            return None;
        }
        let id = r.id();
        if let Some(leg) = Self::part_leg(node, r) {
            return self.judge_part_move(r, node, k, cur, rpc, leg);
        }
        // a move takes the whole finalized balance less the fee (no dust is left behind), and only one that lands is signed: a move
        // Solana refuses for rent would still pay its fee, a cost to the reserve
        let whole = |account: &[u8; 32]| {
            let bal = rpc.balance(&crate::sol::address(account), "finalized").ok()?;
            (r.sweep_lamports.checked_add(r.fee)? == bal && move_lands(rpc, &cur.account, r.sweep_lamports)?).then_some(())
        };
        match r.source {
            None if !r.legs.is_empty() => {
                for nf in &r.legs {
                    if !self.payable(node, nf) || self.book.locks.get(nf).is_some_and(|l| *l != id) {
                        return None;
                    }
                }
            }
            // ⭐ A-F334: a replaced row's own vault account, moved whole (less the fee) to the current one (`message_of` refuses
            // the current account moving into itself)
            None => whole(&k.account)?,
            Some(tag) => {
                let (since, at) = self.book.deposits.get(&tag)?;
                if *since != r.since_tick {
                    return None; // ⭐ A-F334: a deposit account is its own row's key re-randomized: only that row signs its sweep
                }
                whole(at)?;
            }
        }
        // a sweep or a hand-over is custody's own move: signed only on a fee a ledger carries without its notes
        if r.legs.is_empty() && !self.custody_move_funded(r, node) {
            return None;
        }
        let named = judged_naming(node, r)?;
        message_of(&self.book, r, &cur.account, &k.group, &k.seed, crate::frost_lane::view_seed(cur.vault, cur.since_tick, cur.coin).as_ref(), named.as_ref())
    }

    /// ⭐ A-F359 — the part's lock id when round `r` moves this vault's Solana part: it names that id alone, from the vault account (no
    /// source). `None` for every other round, and once no slot of this vault is at rest.
    fn part_leg(node: &Node, r: &Round) -> Option<[u8; 32]> {
        let leg = rebalance_leg_id(node, node.vault_here())?;
        (r.vault == node.vault_here() && r.source.is_none() && r.legs == [leg]).then_some(leg)
    }

    /// ⭐ A-F359 — JUDGE A MOVE OF THIS VAULT'S SOLANA PART (`judge` checked the rows, the fee's bound and the blockhash): the message
    /// this node would sign, or `None`. The round is signed by the CURRENT row of the vault, outside a merge, and names nothing but
    /// the part's lock id; it pays what [`part_payment`] reads on this node's own chain and source (exactly the part, to the account
    /// of the key the receiving vault consented to while it is that vault's current key), naming the part's reference key and mark
    /// ([`part_message`]); its fee is the vault's own, so it is signed only on a fee a ledger carries ([`Self::custody_move_funded`]).
    /// F4: this custodian commits to one round of the part at a time; [`Self::release_dead_part`] frees it for the next.
    fn judge_part_move(&self, r: &Round, node: &Node, k: &Keys, cur: &Dest, rpc: &SolRpc, leg: [u8; 32]) -> Option<Vec<u8>> {
        let current = (k.vault, r.since_tick) == (cur.vault, cur.since_tick) && k.vault == node.vault_here();
        if !current || r.archive.is_some() || r.names.is_some() || r.sweep_lamports != 0 || self.book.locks.get(&leg).is_some_and(|l| *l != r.id()) || !self.custody_move_funded(r, node) {
            return None;
        }
        let (to, lamports, ref_key) = part_payment(node, rpc, k.coin, &k.account, r.fee)?;
        Some(part_message(&k.account, &to, lamports, &ref_key, &r.blockhash))
    }

    /// ⭐ A-F359 / A-F360 — MAY THIS CUSTODIAN COMMIT TO ROUND `r` (the step that takes its lock)? Any round but a part move; a part move
    /// only in the first half of the cancel's wait (`Node::rebalance_move_open`), and only once its blockhash is in the part rounds'
    /// file, so this custodian can show the round dead after a restart before it lets the lock go. Marks a part move's round.
    fn may_commit(&mut self, node: &Node, r: &Round) -> bool {
        let Some(leg) = Self::part_leg(node, r) else { return true };
        let id = r.id();
        self.parts.insert(id);
        if !node.rebalance_move_open(r.vault) {
            return false;
        }
        self.part_rounds.entry(leg).or_default().insert(id, r.blockhash);
        self.save_part_rounds()
    }

    fn signed_part(signer: (&[u8], &[u8]), id: &[u8; 32], kind: u8, member: [u8; 32], entries: Vec<(u16, Vec<u8>)>) -> Option<Part> {
        let mut p = Part { member, entries, pubkey: signer.0.to_vec(), sig: Vec::new() };
        p.sig = crate::pqauth::ml_dsa_sign(&Round::part_statement(id, kind, &p), signer.1)?;
        Some(p)
    }

    /// This node's commitments, then (once the signing set is fixed) its shares: `true` when the round grew. `k`: the key of the row
    /// that signs the round; `cur`: the current row's.
    fn contribute(&mut self, r: &mut Round, node: &Node, k: &Keys, cur: &Dest, rpc: &SolRpc, signer: (&[u8], &[u8])) -> bool {
        let Some(msg) = self.judge(r, node, k, cur, rpc) else { return false };
        let Some(me) = node.custodian_id() else { return false };
        let id = r.id();
        let mut grew = false;
        // ⭐ A-F361: a round whose signing set is whole takes no further commit (a lower slot's would replace a set already sharing)
        if !r.commits.iter().any(|p| p.member == me) && signing_set(r, k.min).is_none() && self.may_commit(node, r) {
            let mut entries = Vec::new();
            for (slot, kp) in &k.mine {
                let (n, c) = frost_sol::sign_commit(kp);
                let Ok(b) = c.serialize() else { continue };
                self.nonces.insert((id, *slot), n);
                entries.push((*slot, b));
            }
            if let Some(p) = Self::signed_part(signer, &id, 1, me, entries) {
                r.commits.push(p);
                grew = true;
                for nf in &r.legs {
                    self.book.locks.insert(*nf, id);
                }
                self.save();
            }
        }
        let Some(set) = signing_set(r, k.min) else { return grew };
        if r.shares.iter().any(|p| p.member == me) || !set.keys().any(|id| k.mine.keys().any(|s| frost_sol::slot_id(*s) == Some(*id))) {
            return grew;
        }
        let pkg = SigningPackage::new(set.clone(), &msg);
        let mut entries = Vec::new();
        for (slot, kp) in &k.mine {
            let Some(sid) = frost_sol::slot_id(*slot) else { continue };
            if !set.contains_key(&sid) {
                continue;
            }
            let Some(n) = self.nonces.remove(&(id, *slot)) else { continue };
            let Ok(share) = frost_sol::sign_share(&pkg, &n, kp, r.source.as_ref()) else { continue };
            entries.push((*slot, share.serialize()));
        }
        if let Some(p) = Self::signed_part(signer, &id, 2, me, entries) {
            r.shares.push(p);
            grew = true;
        }
        grew
    }

    /// The round from the mesh: every part's signature and slots checked against this node's chain, then this node's own parts
    /// added; `(relay it, messages to send)`.
    pub fn on_round(&mut self, bytes: &[u8], node: &Node, frost: &crate::frost_lane::FrostLane, coin: u32, signer: Option<(&[u8], &[u8])>) -> (bool, Vec<WireMsg>) {
        let Some(incoming) = Round::decode(bytes) else { return (false, Vec::new()) };
        let Some((cur, rpc, signer)) = prepare_inputs(signer, SolRpc::from_env, || dest_of(node, coin)) else { return (false, Vec::new()) };
        // ⭐ A-F334/A-F336: a round is its own row's members' to sign (a replaced row's sweeps and hand-over, the current row's
        // payouts), whether or not this node keeps the current row
        let Some(k) = keys_at(node, frost, coin, incoming.since_tick) else { return (false, Vec::new()) };
        let k = &k;
        let Some(row) = node.peg().vault_keys(k.vault).iter().find(|r| r.since_tick == incoming.since_tick) else { return (false, Vec::new()) };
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
        // ⭐ A-F337: a round this node does not judge payable now (landed, spent, stale or forged) never enters its slots: a member
        // still re-sending a round this node settled cannot bring it back to hold its next round until the blockhash ages out
        if !self.slots.contains_key(&id) && self.judge(&incoming, node, k, &cur, &rpc).is_none() {
            return (false, Vec::new());
        }
        let slot = self.slots.entry(id).or_insert(Slot { round: Round { commits: Vec::new(), shares: Vec::new(), ..incoming.clone() }, since_ms: 0, sent: None });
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
        let grew = self.contribute(&mut r, node, k, &cur, &rpc, signer) || (r.commits.len(), r.shares.len()) != before;
        if let Some(s) = self.slots.get_mut(&id) {
            s.round = r.clone();
        }
        (grew, if grew { vec![WireMsg::SolRound(r.encode())] } else { Vec::new() })
    }

    /// The poll: settle what finalized, propose (payouts, else one sweep) on this node's turn, send what has every share.
    pub fn tick(&mut self, node: &mut Node, frost: &crate::frost_lane::FrostLane, coin: u32, signer: Option<(&[u8], &[u8])>, now_ms: u64) -> Vec<WireMsg> {
        let mut out = Vec::new();
        if now_ms.saturating_sub(self.last_poll_ms) < POLL_MS {
            return out;
        }
        self.last_poll_ms = now_ms;
        // ⭐ A-F336: a node keeping packages of ANY live row runs the lane (a replaced row's members sign its moves into the current
        // row's public account); a payout is signed by the current row's members only (`keys_at` of the round's row)
        let Some((k, rpc, signer)) = prepare_inputs(signer, SolRpc::from_env, || dest_of(node, coin).filter(|_| keeps_a_row(node, frost, coin))) else {
            // A-F319 — CACHE-ONLY: no source, keys (no live row kept here, or no current row recorded) or signer: nothing observed, HELD
            node.set_coin_reserve_solvency_hold(coin, true);
            // A-F334 — CACHE-ONLY: nor any replaced row read: none may retire on this custodian's word
            node.set_replaced_coin_view(coin, BTreeMap::new());
            return out;
        };
        // A-F319 — CACHE-ONLY: settles this node's own book from its own source; a released leg stays owed until its payment is found
        self.settle_all(node, coin, &rpc); // CACHE-ONLY: settles this node's own book from its own source
        self.witness(&rpc);
        // ⭐ A-F335 — CACHE-ONLY: each move this node aggregated, final on its own source, becomes evidence of its fee for the chain
        self.costs_tick(node, coin, &rpc);
        // ⭐ A-F334 — CACHE-ONLY: each replaced row's SOL read empty or not by this node's own source; only an empty row lets this
        // custodian sign its retire (`Node::vault_key_retire_due`)
        let replaced = self.replaced_empty(node, coin, &rpc);
        node.set_replaced_coin_view(coin, replaced);
        // A-F319 — CACHE-ONLY: this node's own observation of its vault's SOL vs the reserve; it gates only this node's attestation
        // of NEW SOL issuance (`peg::solvency_hold_of`), recomputed every poll from its own source, never a transition
        self.report_solvency(node, coin, &rpc);
        out.extend(self.start_round(node, frost, &k, &rpc, signer, now_ms));
        let ids: Vec<[u8; 32]> = self.slots.keys().copied().collect();
        for id in ids {
            self.send_if_signed(&id, node, frost, &k, &rpc, now_ms);
            if let Some(s) = self.slots.get(&id) {
                if s.sent.is_none() {
                    out.push(WireMsg::SolRound(s.round.encode()));
                }
            }
        }
        out
    }

    /// ⭐ A-F319 (DB-122 F6 for SOL) — this custodian's verdict on its vault's SOL, from ITS OWN source, at finalized slots:
    ///   owed  = the reserve its openings of SOL's two ledgers commit to + the release of every burn still in its book
    ///   seen  = the vault account, then each minted deposit account of this key row still to sweep
    ///   short = owed > seen (`peg::reserve_short`)
    /// EACH PAYOUT IS DEDUCTED EXACTLY ONCE: the chain took a burn's release out of the reserve when it applied the burn, but the
    /// vault still owes it, so it is added to `owed` while the book holds it; `settle` drops it the poll its payout is final, and
    /// from then the vault's own balance shows it gone, read no lower than that payout's slot (`floor`). A payout
    /// final between `settle` and the reading is deducted twice for one poll (held, never clear). The vault is read FIRST and each
    /// later batch of up to [`crate::sol::ONE_CALL_ACCOUNTS_MAX`] deposit accounts at a slot no lower: money only ever moves from a
    /// deposit account into the vault (a sweep), so a sweep between two readings can only be missed, never counted twice. Short ⇒
    /// new SOL issuance is held on this node, never a redemption. UNKNOWN IS HELD: a reading that does not answer whole records
    /// HELD, never leaving an older clear verdict standing.
    fn report_solvency(&mut self, node: &mut Node, coin: u32, rpc: &SolRpc) {
        let short = self.vault_short(node, coin, rpc).unwrap_or(true);
        node.set_coin_reserve_solvency_hold(coin, short);
    }

    /// ⭐ R7, COINS FIRST (A-F358) — what this custodian's LATEST poll of its own Solana source showed its vault holding, in lamports:
    /// every live row's vault account and every deposit account booked (the reading [`Self::report_solvency`] judges, at finalized
    /// slots): what the merge lane reads before this custodian accepts ledgers into its vault. `None` when the latest poll did not
    /// read it whole (no source, no floor, or a batch that did not answer): an older figure is never offered.
    /// CACHE-ONLY: this node's own view of Solana; it decides only what THIS custodian signs.
    #[must_use]
    pub fn coins_seen(&self) -> Option<u128> {
        self.seen.filter(|(at, _)| *at == self.last_poll_ms).map(|(_, s)| s)
    }

    /// The proposer's round (payouts, else one sweep, else one hand-over), while none is in flight here: no live round, and no move
    /// aggregated and not yet final (`costs.pending`, kept across a restart, so a restart never builds a second spend of the same
    /// account). ⭐ A-F334: a round of a replaced row is signed by that row's key; this node joins it only when it keeps that row's
    /// packages (its members sign it).
    fn start_round(&mut self, node: &Node, frost: &crate::frost_lane::FrostLane, cur: &Dest, rpc: &SolRpc, signer: (&[u8], &[u8]), now_ms: u64) -> Option<WireMsg> {
        if !Self::am_proposer(node) || !self.slots.is_empty() || !self.costs.pending.is_empty() {
            return None;
        }
        let mut r = self.propose(node, cur, rpc, cur.coin)?;
        if let Some(k) = keys_at(node, frost, cur.coin, r.since_tick) {
            self.contribute(&mut r, node, &k, cur, rpc, signer);
        }
        self.slots.insert(r.id(), Slot { round: r.clone(), since_ms: now_ms, sent: None });
        Some(WireMsg::SolRound(r.encode()))
    }

    /// ⭐ A-F335 — CACHE-ONLY: each move this node aggregated (`costs.pending`) that its own source shows final becomes evidence of its
    /// fee (a failed one too: it paid it), and its deposit leaves the book; one whose blockhash aged out unlanded is dropped. Then up
    /// to `LOCATE_LEGS` deposits still booked whose accounts read empty (swept while this node was down, or by a row whose packages
    /// it never kept) are found in their own account's history: a deposit account's only spend is the vault's sweep. Nothing is kept
    /// that `judge_move` does not judge. ⭐ A-F351: last, each swept deposit is named in this node's release until the chain applies
    /// it ([`Self::release_swept`]).
    fn costs_tick(&mut self, node: &mut Node, coin: u32, rpc: &SolRpc) {
        let mut changed = false;
        let pending: Vec<(String, SolPending)> = self.costs.pending.iter().map(|(s, p)| (s.clone(), p.clone())).collect();
        for (sig, p) in pending {
            // a move final here leaves `pending` judged (its fee kept) or refused (logged): never held forever; one that never landed
            // leaves once its blockhash is past (if it landed after all, the history search below finds it)
            match rpc.transaction_move(&sig) {
                Ok(Some(m)) => {
                    match cost_from(node, coin, &sig, p.since_tick, p.tag, &m) {
                        Some(e) => self.keep_cost(&e),
                        None => eprintln!("[sol-payout] ⛔ a move this node aggregated is final but not the move it signed: no fee is kept for it"),
                    }
                    self.costs.pending.remove(&sig);
                    changed = true;
                }
                Ok(None) if !rpc.blockhash_valid(&p.blockhash).unwrap_or(true) => {
                    self.costs.pending.remove(&sig);
                    changed = true;
                }
                _ => {}
            }
        }
        changed |= self.walk_idle(node, coin, rpc);
        if changed {
            self.save_costs();
        }
        self.release_swept(node, coin);
    }

    /// ⭐ A-F334 (Codex REVIEWs bfc39f10911407fb, c4723dd5414d6e5a) — CACHE-ONLY: which accounts are walked this poll. The accounts
    /// are read in calls of `ONE_CALL_ACCOUNTS_MAX`: every replaced row's vault account first, then the booked deposits not in a live
    /// round from just after the deposit the last poll visited last, round the book, until LOCATE_LEGS deposits read empty have
    /// been found (later deposits are not read that poll) or a call does not answer. Each replaced row's account read at dust at
    /// most gets one history page (its row reads empty only on this poll's check); each of those deposits gets one page (a visit).
    /// With E deposits reading empty and every call answering, each is visited once within ceil(E / LOCATE_LEGS) polls, so none
    /// waits behind others for ever. A visit takes a deposit out of the book only when its page reaches its sweep, final at this
    /// source and judged (or booked already); a longer history or a sweep not yet final takes further visits. Every walk is whole
    /// again only as of this poll: money that arrived and left between two polls (a gift, then its hand-over) is on this poll's
    /// page from the newest. `true` when the costs record changed.
    fn walk_idle(&mut self, node: &Node, coin: u32, rpc: &SolRpc) -> bool {
        // O1-INFINITY-REVIEWED: the replaced rows (retired once accounted and empty) and the booked deposits not in a live round
        // (swept within a few polls of their mint): at most ceil((rows + deposits) / ONE_CALL_ACCOUNTS_MAX) readings, one history
        // page a poll for each replaced row's account and at most LOCATE_LEGS for the deposits'
        let live: BTreeSet<Option<[u8; 32]>> = self.slots.values().map(|s| s.round.source).chain(self.costs.pending.values().map(|p| p.tag)).collect();
        let vault = node.vault_here();
        let replaced = node.peg().vault_keys(vault).iter().filter(|r| r.replaced_tick.is_some()).filter_map(|r| Some((None, r.since_tick, node.peg().vault_coin_key(vault, r.since_tick, coin)?)));
        let from = self.deposit_walk_from;
        let (after, before): (Vec<_>, Vec<_>) =
            self.book.deposits.iter().filter(|(t, _)| !live.contains(&Some(**t))).map(|(t, (s, a))| (Some(*t), *s, *a)).partition(|(t, _, _)| from.is_none_or(|f| t.is_some_and(|t| t > f)));
        let idle: Vec<(Option<[u8; 32]>, u64, [u8; 32])> = replaced.chain(after).chain(before).collect();
        self.walks.retain(|(since, tag), _| idle.iter().any(|(t, s, _)| s == since && t == tag));
        for w in self.walks.values_mut() {
            w.whole = false;
        }
        let Some(floor) = self.floor.reading() else { return false };
        let (mut changed, mut pages) = (false, 0);
        for batch in idle.chunks(crate::sol::ONE_CALL_ACCOUNTS_MAX) {
            if pages >= LOCATE_LEGS && batch.first().is_some_and(|(tag, _, _)| tag.is_some()) {
                break; // only deposits left, and their pages for this poll are spent
            }
            let addrs: Vec<String> = batch.iter().map(|(_, _, a)| crate::sol::address(a)).collect();
            let Ok((slot, read)) = rpc.balances_from_slot(&addrs, floor) else { break };
            for (((tag, since, _), addr), l) in batch.iter().zip(&addrs).zip(&read) {
                // a replaced row's account holding dust at most, a deposit's empty: what it paid is accounted for before its row
                // reads empty
                let spent = if tag.is_some() { *l == 0 } else { *l <= FEE_PER_SIGNATURE };
                if spent && (tag.is_none() || pages < LOCATE_LEGS) {
                    if tag.is_some() {
                        pages += 1;
                        self.deposit_walk_from = *tag;
                    }
                    changed |= self.walk(node, coin, rpc, addr, (*since, *tag), slot);
                }
            }
        }
        // ⭐ A-F339 v4 (Codex's review of 21eddd54b): a replaced row this poll's whole reading found paid out (or carrying a name) and
        // named by no move is PINNED in the record (`node_files::PayerRows::pin`): should the chain retire it so all the same (custodians
        // of a version before A-F339 v4 signing), no walk could learn it again, and the record keeps it; once named it is unpinned
        let read: Vec<(u64, bool)> = self.walks.iter().filter(|((_, tag), w)| tag.is_none() && w.whole).map(|((since, _), w)| (*since, w.paid && !w.named)).collect();
        for (since, unnamed) in read {
            self.payers.pin(&book_path(), since, unnamed);
        }
        changed
    }

    /// ⭐ A-F334 (Codex REVIEW 1c0c0db03) — CACHE-ONLY: ACCOUNT FOR WHAT THE ACCOUNT `addr` PAID: the vault account of row `at.0` (`at.1`
    /// `None`), or the deposit account of `at.1` booked under it. One page of its finalized history a poll, newest first, from where
    /// the last poll stopped, at a slot no lower than its balance's reading (`slot`). Each move it paid is judged (`cost_from`) and
    /// kept as evidence (`keep_cost`), or, booked already, known (a deposit whose sweep is booked leaves the book). The walk is
    /// WHOLE at the first transaction the account paid that is not a move (a payout: no move of a vault account comes before its
    /// row is replaced, and none of a deposit account but its sweep), at the signature the last whole walk started from, or at
    /// the history's start, and whole only when this poll's page started from the newest: a walk that took several pages is
    /// confirmed by the next poll's (anything that landed above it meanwhile is on that page). An answer missing, not final
    /// here, or refused leaves it where it stands, not whole. `true` when the costs record changed.
    fn walk(&mut self, node: &Node, coin: u32, rpc: &SolRpc, addr: &str, at: (u64, Option<[u8; 32]>), slot: u64) -> bool {
        let mut w = self.walks.remove(&at).unwrap_or_default();
        let fresh = w.cursor.is_none();
        let ledger = node.ledger_here(crate::peg::SOL_PEG_ASSET_ID);
        let row = node.peg().vault_coin_key(node.vault_here(), at.0, coin).filter(|_| at.1.is_none());
        let mut changed = false;
        if let Ok(page) = rpc.signatures_for(addr, w.cursor.as_deref(), LOCATE_PAGE, Some(slot)) {
            if w.cursor.is_none() {
                w.top = page.first().map(|(s, _, sl)| (s.clone(), *sl)).or_else(|| w.upto.clone());
            }
            let mut end = page.len() < LOCATE_PAGE;
            for (sig, _, _) in &page {
                if w.upto.as_ref().is_some_and(|(u, _)| u == sig) {
                    end = true;
                    break;
                }
                let Ok(Some(m)) = rpc.transaction_move(sig) else {
                    end = false;
                    break; // not final at this source yet: resumed here next poll
                };
                w.cursor = Some(sig.clone());
                w.named |= m.ok && row.is_some_and(|a| names_row(node, coin, &m, at.0, &a));
                if m.keys.first().map(String::as_str) != Some(addr) {
                    w.paid |= m.ok && row.is_some_and(|a| carries_name(node, coin, &m, at.0, &a));
                    continue; // paid by another: money in (and a giver's name, when it carries one)
                }
                let Some(e) = cost_from(node, coin, sig, at.0, at.1, &m) else {
                    w.paid = true;
                    end = true;
                    break; // paid by it, not a move: nothing older is a move
                };
                if node.reserve_cost_booked(ledger, &e.key()) {
                    if let Some(tag) = e.tag.filter(|_| e.ok) {
                        self.drop_swept(&tag);
                    }
                } else if !self.costs.evidence.contains_key(&e.key()) {
                    self.keep_cost(&e);
                    changed = true;
                }
            }
            // a deposit still booked after a whole walk is walked again from the newest: it leaves only by its sweep
            if end {
                w = if at.1.is_some() { Walk::default() } else { Walk { upto: w.top.take(), top: None, cursor: None, whole: fresh, ..w } };
            }
        }
        self.walks.insert(at, w);
        changed
    }

    /// Keep evidence judged true (this node's own, or another custodian's): its fee is in flight here until booked, and a deposit
    /// its successful sweep emptied leaves the book (its sweep landed, whoever sent it).
    fn keep_cost(&mut self, e: &SolCost) {
        self.costs.evidence.insert(e.key(), e.encode());
        if let Some(tag) = e.tag.filter(|_| e.ok) {
            self.drop_swept(&tag);
        }
    }

    /// ⭐ A-F351 — THE ONE WAY A SWEPT DEPOSIT LEAVES THE BOOK (its sweep landed final, whoever sent it): its id (the replay id of its
    /// account's Base58 text, the one spelling 32 bytes have) is kept beside the book first ([`crate::node_files::SweptDeposits`]),
    /// so the lane names it in its release until the chain applies it; a deposit whose id could not be written stays booked.
    fn drop_swept(&mut self, tag: &[u8; 32]) {
        let Some(&(_, at)) = self.book.deposits.get(tag) else { return };
        if self.swept.note(&book_path(), crate::peg::deposit_id_for_reserve_address(&crate::sol::address(&at))) {
            self.book.deposits.remove(tag);
            self.save();
        }
    }

    /// ⭐ A-F351 — each poll, the swept deposits whose release the chain still owes are named in this custodian's own release
    /// again (`Node::queue_deposit_swept`); one the chain holds nothing of leaves the file.
    fn release_swept(&mut self, node: &mut Node, coin: u32) {
        let ledger = node.ledger_here(coin);
        self.swept.retain_owed(&book_path(), |d| node.queue_deposit_swept(ledger, d));
    }

    /// ⭐ A-F335 — the moves this custodian judged final whose fee the chain has not booked yet, for `node_runtime::reserve_cost_tick`
    /// to sign (`Class::ReserveCost` on SOL's USDm ledger); one the chain booked leaves the file here.
    pub fn cost_evidence(&mut self, node: &Node) -> Vec<Vec<u8>> {
        let ledger = node.ledger_here(crate::peg::SOL_PEG_ASSET_ID);
        let before = self.costs.evidence.len();
        self.costs.evidence.retain(|k, _| !node.reserve_cost_booked(ledger, k));
        if self.costs.evidence.len() != before {
            self.save_costs();
        }
        self.costs.evidence.values().cloned().collect()
    }

    /// ⭐ A-F335 — JUDGE A MOVE'S FEE on this custodian's own Solana source (`judge_move`): `(SOL's USDm ledger, the fee, the key it is
    /// booked under)`, or `None` for evidence of another kind, of another vault, already booked, not final here, or not a move of
    /// this vault's own accounts.
    pub fn judge_cost(&self, evidence: &[u8], node: &Node, rpc: &SolRpc) -> Option<(u32, u64, [u8; 32])> {
        let e = SolCost::decode(evidence)?;
        if e.vault != node.vault_here() || node.reserve_cost_booked(node.ledger_here(crate::peg::SOL_PEG_ASSET_ID), &e.key()) {
            return None;
        }
        let fee = judge_move(node, &e, &rpc.transaction_move(&e.sig).ok()??)?;
        node.reserve_cost_header(crate::peg::SOL_PEG_ASSET_ID, fee, &e.key())?;
        Some((crate::peg::SOL_PEG_ASSET_ID, fee, e.key()))
    }

    /// ⛔ A-F356 v3 — WHETHER THIS MEMBER MAY SIGN CUSTODY MOVE `r` (a deposit's sweep or a replaced row's hand-over) on its fee
    /// ([`Node::custody_move_funded`]), counting every move held whose fee the chain has not booked and every other custody round
    /// in flight (one in both counts twice: the reading only errs toward not signing).
    fn custody_move_funded(&self, r: &Round, node: &Node) -> bool {
        let ledger = node.ledger_here(crate::peg::SOL_PEG_ASSET_ID);
        let seen = fees_in_flight(&self.costs.evidence, |key| node.reserve_cost_booked(ledger, key), u64::MAX);
        let id = r.id();
        let signed = self.slots.iter().filter(|(k, s)| **k != id && (s.round.legs.is_empty() || self.parts.contains(*k))).fold(0u64, |t, (_, s)| t.saturating_add(s.round.fee));
        node.custody_move_funded(crate::peg::SOL_PEG_ASSET_ID, seen.saturating_add(signed), r.fee)
    }

    /// Another custodian's evidence judged true here (`judge_cost`): kept, so its fee is in flight in this node's reading too.
    pub fn hold_cost_evidence(&mut self, evidence: &[u8]) {
        if let Some(e) = SolCost::decode(evidence) {
            if !self.costs.evidence.contains_key(&e.key()) {
                self.keep_cost(&e);
                self.save_costs();
            }
        }
    }

    /// ⭐ A-F334 — CACHE-ONLY: for each REPLACED row of this node's vault, whether this node's own source reads nothing under it
    /// ([`row_empty`]): no minted deposit booked under that row still waits for its sweep (one leaves the book only once its sweep
    /// is final), no move it signed or received waits for its fee's booking, everything its vault account paid is accounted for
    /// (`walk`), and that account, read at a finalized slot no lower than the settlement floor, holds dust at most; then a row
    /// not empty keeps every newer row (`retire_views`). A row with no floor or a source that does not answer reads `false`; one
    /// with no recorded SOL key reads `false` and keeps no other.
    fn replaced_empty(&self, node: &Node, coin: u32, rpc: &SolRpc) -> BTreeMap<(u32, u64), bool> {
        let vault = node.vault_here();
        let floor = self.floor.reading();
        let ledger = node.ledger_here(crate::peg::SOL_PEG_ASSET_ID);
        let rows: Vec<u64> = node.peg().vault_keys(vault).iter().map(|r| r.since_tick).collect();
        let owing = cost_rows(&self.costs, |key| node.reserve_cost_booked(ledger, key), &rows);
        let own: Vec<(u64, Option<bool>)> = node
            .peg()
            .vault_keys(vault)
            .iter()
            .filter(|r| r.replaced_tick.is_some())
            .map(|r| {
                let Some(key) = node.peg().vault_coin_key(vault, r.since_tick, coin) else { return (r.since_tick, None) };
                let lamports = floor.and_then(|f| rpc.balances_from_slot(&[crate::sol::address(&key)], f).ok()).map(|(_, l)| l);
                // ⭐ A-F334: a move it signed or received whose fee the chain has not booked keeps the row (the booking judges its
                // key), and so does one it paid that this node has not accounted for yet. ⭐ A-F339 v4: a row that paid out reads empty
                // only once a move of the vault names it (`names_row`), so a walk can learn every retired row again from the live ones
                // (`node_files::PayerRows::refresh` caps its trail on that); a payout of the current row names it (`naming_due`)
                let accounted = self.walks.get(&(r.since_tick, None)).is_some_and(|w| w.whole && (w.named || !w.paid));
                let waiting = self.book.deposits.values().any(|(since, _)| *since == r.since_tick) || owing.contains(&r.since_tick) || !accounted;
                (r.since_tick, Some(row_empty(waiting, lamports)))
            })
            .collect();
        retire_views(&own).into_iter().map(|(since, empty)| ((vault, since), empty)).collect()
    }

    /// The verdict [`Self::report_solvency`] records, `None` when any reading does not answer whole. ⭐ A-F334 / A-F335: the
    /// vault's SOL is every live row's vault account and every deposit booked under any row, and a move's fee the accounts no
    /// longer hold counts while the chain has not booked it (`fees_in_flight`, at the lowest slot read: a fee landed above it may
    /// still be in an account read there).
    fn vault_short(&mut self, node: &Node, coin: u32, rpc: &SolRpc) -> Option<bool> {
        let reserve = node.custodian_coin_reserve_value(coin)?;
        let owed = self.book.obligations.iter().filter(|(nf, _)| !self.tags.dormant(node, nf)).try_fold(reserve, |t, (_, o)| t.checked_add(u128::from(o.release_lamports)))?;
        let vault = node.vault_here();
        let rows = node.peg().vault_keys(vault).iter().filter_map(|r| node.peg().vault_coin_key(vault, r.since_tick, coin));
        // Multiple rows can name one physical balance. Keep the first occurrence so
        // the vault still precedes deposits across successive slot-bounded batches.
        let mut named = BTreeSet::new();
        let accounts: Vec<String> = rows.chain(self.book.deposits.values().map(|(_, at)| *at))
            .filter(|a| named.insert(*a))
            .map(|a| crate::sol::address(&a))
            .collect();
        let (mut slot, mut lowest, mut seen) = (self.floor.reading()?, None, 0u128);
        for batch in accounts.chunks(crate::sol::ONE_CALL_ACCOUNTS_MAX) {
            let (at, lamports) = rpc.balances_from_slot(batch, slot).ok()?;
            (slot, lowest) = (at, lowest.or(Some(at)));
            seen = lamports.iter().fold(seen, |t, l| t.saturating_add(u128::from(*l)));
        }
        self.seen = Some((self.last_poll_ms, seen));
        let ledger = node.ledger_here(crate::peg::SOL_PEG_ASSET_ID);
        let in_flight = fees_in_flight(&self.costs.evidence, |key| node.reserve_cost_booked(ledger, key), lowest?);
        Some(crate::peg::reserve_short(owed, seen, u128::from(in_flight)))
    }

    /// ⭐ A-F339 v4 — THE REPLACED ROW THE NEXT PAYOUT OF THE CURRENT ROW `k` NAMES (`Round::names`): the oldest replaced row this
    /// node's own walk of its vault account read whole, paid out or carrying another row's name ([`carries_name`]), and named by no
    /// move of the vault ([`names_row`]: drained by its payouts, it made no hand-over; or its hand-over carried no archive that
    /// opens), with the archive of it this node forms under
    /// `k`'s view seed. Without it no walk could learn that row again once the chain retires it, and no custodian signs its retire
    /// (`replaced_empty`). A payout carries it beside at most `PAYOUTS_MAX - 1` legs, under the payout's own one fee. `None` when there
    /// is none, or this node holds either view seed no longer.
    /// CACHE-ONLY: decides only what this node proposes.
    fn naming_due(&self, node: &Node, k: &Dest) -> Option<(u64, [[u8; 32]; 2])> {
        let next = crate::frost_lane::view_seed(k.vault, k.since_tick, k.coin)?;
        node.peg().vault_keys(k.vault).iter().filter(|r| r.replaced_tick.is_some() && r.since_tick != k.since_tick).find_map(|r| {
            self.walks.get(&(r.since_tick, None)).filter(|w| w.whole && w.paid && !w.named)?;
            let account = node.peg().vault_coin_key(k.vault, r.since_tick, k.coin)?;
            let seed = crate::frost_lane::view_seed(k.vault, r.since_tick, k.coin)?;
            Some((r.since_tick, archive_halves(&crate::node_files::row_archive(&next, &account, &seed, r.since_tick))))
        })
    }

    /// ⭐ A-F359 — THIS VAULT'S SOLANA PART MOVE while its part is at rest, proposed ahead of any burn it pays, since it must be signed
    /// in the first half of the cancel's wait (A-F360): not during a merge, not while this custodian holds the part's lock (a round of
    /// it in flight, or one not yet shown dead: [`Self::release_dead_part`]) or found it moved, and only a round its own judge would
    /// sign now ([`part_payment`], [`Self::custody_move_funded`]). Its one leg is the part's lock id.
    /// CACHE-ONLY: decides only what this node proposes; every signer judges the round on its own chain (`judge_part_move`).
    fn propose_part_move(&self, node: &Node, k: &Dest, rpc: &SolRpc, base: &Round) -> Option<Round> {
        let here = node.vault_here();
        let leg = rebalance_leg_id(node, here)?;
        if k.vault != here || !node.rebalance_move_open(here) || self.book.locks.contains_key(&leg) || self.part_scans.get(&leg).is_some_and(|s| s.found.is_some()) {
            return None;
        }
        let r = Round { legs: vec![leg], ..base.clone() };
        part_payment(node, rpc, k.coin, &k.account, r.fee)?;
        // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line — custody's own move between its own vaults; no user, amount or address
        self.custody_move_funded(&r, node).then(|| eprintln!("[sol-payout] PROPOSING the rebalance's SOL move to the receiving vault's consented account")).map(|()| r)
    }

    fn propose(&self, node: &Node, k: &Dest, rpc: &SolRpc, coin: u32) -> Option<Round> {
        let blockhash = rpc.latest_blockhash().ok()?;
        let fee = FEE_PER_SIGNATURE;
        // `k` is the row every move pays into: while this vault's merge is due, the receiving vault's ([`dest_of`]): nothing is paid
        let here = node.vault_here();
        let (names, archive) = if k.vault == here { self.naming_due(node, k).map_or((None, None), |(s, a)| (Some(s), Some(a))) } else { (None, None) };
        let legs: Vec<[u8; 32]> = self.book.obligations.keys().filter(|nf| k.vault == here && !self.book.locks.contains_key(*nf) && self.payable(node, nf)).take(PAYOUTS_MAX - usize::from(names.is_some())).copied().collect();
        let base = Round { vault: here, since_tick: k.since_tick, coin, to_since: k.since_tick, source: None, legs: Vec::new(), sweep_lamports: 0, blockhash, fee, archive: None, names: None, commits: Vec::new(), shares: Vec::new() };
        if let Some(part) = self.propose_part_move(node, k, rpc, &base) {
            return Some(part);
        }
        if !legs.is_empty() {
            return Some(Round { legs, names, archive, ..base });
        }
        // nothing to pay: move the oldest waiting deposit account, then each giving row's own vault account ([`gives`]), whole
        // less the fee, into `k`; each is signed by the row it sits under, and only a move that lands (`move_lands`)
        let moves = self.book.deposits.iter().map(|(tag, (since, at))| (*since, Some(*tag), *at)).chain(
            node.peg().vault_keys(here).iter().filter(|r| gives(node, here, r.since_tick, k)).filter_map(|r| Some((r.since_tick, None, node.peg().vault_coin_key(here, r.since_tick, coin)?))),
        );
        for (since, source, at) in moves.filter(|(_, _, at)| *at != k.account) {
            let bal = rpc.balance(&crate::sol::address(&at), "finalized").ok()?;
            if bal > fee && move_lands(rpc, &k.account, bal - fee)? {
                let archive = source.is_none().then(|| proposed_archive(k, here, since, &at)).flatten();
                return Some(Round { since_tick: since, source, sweep_lamports: bal - fee, archive, ..base });
            }
        }
        None
    }

    /// Aggregate and send a round whose signing set has every share: the proposer at once, any other member a slot later. `cur`:
    /// the current row's key; ⭐ A-F334 a round of a replaced row aggregates under that row's key, on a node that keeps it.
    fn send_if_signed(&mut self, id: &[u8; 32], node: &Node, frost: &crate::frost_lane::FrostLane, cur: &Dest, rpc: &SolRpc, now_ms: u64) {
        let Some(s) = self.slots.get(id) else { return };
        // A-F319: every custodian holding the round's shares aggregates it as soon as they are in, its turn to send or not, so it
        // knows the payout's id and settles it by its own source (`known`); only the send waits for the proposer's slot
        let may_send = Self::am_proposer(node) || now_ms.saturating_sub(s.since_ms) >= crate::btc_payout::PROPOSER_SLOT_MS;
        if s.sent.is_some() || (self.known.contains_key(id) && !may_send) {
            return;
        }
        let r = s.round.clone();
        let Some(k) = keys_at(node, frost, cur.coin, r.since_tick) else {
            self.forget_unsignable_move(id, node, &r, rpc);
            return;
        };
        let k = &k;
        let Some(set) = signing_set(&r, k.min) else { return };
        let shares = shares_in(&r, &set);
        if shares.len() != set.len() {
            return;
        }
        // judged only once the shares are whole: the message is this node's own reading of the round against its book
        let Some(msg) = self.judge(&r, node, k, cur, rpc) else {
            self.forget_spent_move(id, &r);
            return;
        };
        let pkg = SigningPackage::new(set, &msg);
        let Ok(sig) = frost_sol::aggregate(&pkg, &shares, &k.public, r.source.as_ref()) else {
            eprintln!("[sol-payout] ⛔ a round's shares did not aggregate (a share is not its slot's): it waits for its blockhash to age out");
            return;
        };
        // A-F319: the round's status is read by the signature of the exact bytes this node aggregated (Codex REVIEW of d72f2b0ff),
        // never by the text a source answers; an answer naming another transaction is logged and changes nothing
        let sig_id = crate::sol::signature_id(&sig);
        self.known.insert(*id, sig_id.clone()); // A-F319 — CACHE-ONLY: the id this round's transaction carries, whoever sends it
        if !self.record_id(&r, &sig_id) || !may_send {
            return;
        }
        match rpc.send(&crate::sol::signed_with(&sig, &msg)) {
            Ok(txid) => {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line
                eprintln!("[sol-payout] a signed round was sent to Solana");
                if txid != sig_id {
                    eprintln!("[sol-payout] ⛔ the source answered another signature than the one sent: the sent one is followed");
                }
                if let Some(s) = self.slots.get_mut(id) {
                    s.sent = Some(sig_id);
                }
            }
            Err(e) => eprintln!("[sol-payout] Solana did not take the round: {e}"),
        }
    }

    /// ⭐ A-F337 — CACHE-ONLY: a move whose shares are whole, that this node never aggregated and no longer judges payable (it landed
    /// by another member's send, or its account changed), leaves this node's slots now rather than when its blockhash ages out: its
    /// part is given, and held it would hold this node's next round on its turn to propose and be sent on to the others every poll.
    /// One still payable comes back whole with the next member's sending. A payout keeps its slot (and its legs' locks) until it can
    /// no longer land.
    fn forget_spent_move(&mut self, id: &[u8; 32], r: &Round) {
        if r.legs.is_empty() && !self.known.contains_key(id) {
            self.nonces.retain(|(rid, _), _| rid != id);
            self.slots.remove(id);
        }
    }

    /// ⭐ A-F336 — CACHE-ONLY: a move this node holds but cannot sign (it keeps no package of the row the round names: the current
    /// row's proposer of a replaced row's sweep or hand-over) leaves its slots once its source account no longer holds exactly what
    /// the move takes (that row's members landed it, or the account changed and no member signs it), read from public chain data by
    /// this node's own source; held to its blockhash's end it would stop this node proposing the row's next move.
    fn forget_unsignable_move(&mut self, id: &[u8; 32], node: &Node, r: &Round, rpc: &SolRpc) {
        let at = match r.source {
            Some(tag) => self.book.deposits.get(&tag).map(|(_, at)| *at),
            None => node.peg().vault_coin_key(r.vault, r.since_tick, r.coin),
        };
        // no such account any more (the deposit's sweep was found and it left the book, or the row retired): the move is gone
        let gone = at.is_none_or(|at| rpc.balance(&crate::sol::address(&at), "finalized").is_ok_and(|bal| Some(bal) != r.sweep_lamports.checked_add(r.fee)));
        if gone {
            self.forget_spent_move(id, r);
        }
    }

    /// Record what the id `sig_id` of an aggregated round carries, before it may be sent: a payout's legs are followed by it (A-F319
    /// v12, in the settlement record); ⭐ A-F335 a move's fee is owed to the reserve from the moment it may land, so a restart still
    /// finds it and no second move of the same account is built meanwhile (`costs.pending`), with both rows the round names.
    /// `false` when the record was not written: the round is not sent.
    fn record_id(&mut self, r: &Round, sig_id: &str) -> bool {
        if !r.legs.is_empty() && !self.parts.contains(&r.id()) {
            // CACHE-ONLY: each leg's payment followed by this id, kept in the record so a restart still follows it
            self.floor.follow(&r.legs, sig_id);
            if !self.floor.write_before_book(&book_path()) {
                eprintln!("[sol-payout] ⛔ the SOL settlement record was not written: a restart would find these legs' payment by their reference keys");
            }
            return true;
        }
        if self.costs.pending.contains_key(sig_id) {
            return true;
        }
        self.costs.pending.insert(sig_id.to_string(), SolPending { since_tick: r.since_tick, tag: r.source, blockhash: r.blockhash, to_since: Some(r.to_since) });
        self.save_costs()
    }

    /// ⭐ A-F319 v13 — ONE PAGE OF THE SEARCH FOR A RELEASED LEG'S PAYMENT, in this node's own source: the finalized history of the
    /// leg's reference key under a row's view seed (`payers`: each row's vault account and seed, newest first), newest first from the
    /// cursor kept in the record, so pages advance across polls and restarts. Each succeeded signature is checked for its signer;
    /// the first that row's vault account itself signed is the payment, followed by its id from then on (a copy of the reference in
    /// anyone else's transaction is never a payment). A row whose history ends with nothing found passes the search to the next older
    /// row; past the oldest it starts again at the newest (the payment may not be final at this source yet). An answer missing or
    /// not final here ends the page where it stands. The cursor is `"<row's vault account>/<the signature it resumes before>"`.
    /// `true` when the record changed.
    /// ⭐ A-F319 v13 / A-F339 — the rows a released leg's payment may have been signed under, as `(the vault account, the row's view
    /// seed)`, newest row first: this node's vault's live rows ([`live_payers`]), and a retired one while the book owes a leg burned
    /// before this node saw it retired (`node_files::PayerRows`, beside the book). CACHE-ONLY: where this node's own search looks.
    fn payers_of(&mut self, node: &Node, coin: u32, tip: u64) -> Vec<(u64, [u8; 32], [u8; 32])> {
        let owed: Vec<([u8; 32], u64)> = self.book.obligations.iter().map(|(nf, o)| (*nf, o.burn_height)).collect();
        self.payers.refresh(&book_path(), &live_payers(node, coin), tip, &owed, true) // ⭐ A-F339 v4: every retired row named (`names_row`)
    }

    /// ⭐ A-F339 v2 — ONE STEP OF THE WALK BACK THROUGH HAND-OVERS: one page of one searched row's history of incoming hand-overs (its
    /// find key, `archive_find_key`), the rows `payers` (start tick, vault account, view seed) taking turns, newest first from where
    /// the row's last page stopped, down to the newest signature an earlier pass read. Only a row that started after `floor` is read
    /// (no hand-over into an older one comes from a row that could pay a leg the book owes). A succeeded move whose archive opens under
    /// the row's view seed names the giving row, kept from `tip` (`PayerRows::adopt`) when it started at `floor` or later and its
    /// signer is that row's own key: the key the chain still records for that row (Solana checked the signature), or, once the chain
    /// retired the row, a move the chain booked as the vault's (`Node::reserve_cost_booked`: its custodians judged its signer a row's
    /// key). A row's retire waits for the booking of every move it signed (A-F334, `replaced_empty`), so a move neither recorded nor
    /// booked never names a row this node needs, and no signature is read twice. An answer missing or not final here ends the page
    /// where it stands. With `floor` at `u64::MAX` (nothing unfound) no row is read. Either way what is kept is for the rows `payers`
    /// names only. `true` when a row was learned.
    /// CACHE-ONLY: where this node's own search looks; it moves no chain state.
    /// O1-INFINITY-REVIEWED: one page a step (at most `LOCATE_PAGE` signatures and transactions); each signature once in this run
    fn walk_archives(&mut self, node: &Node, rpc: &SolRpc, coin: u32, payers: &[(u64, [u8; 32], [u8; 32])], floor: u64, tip: u64) -> bool {
        self.archive_walks.retain(|account, _| payers.iter().any(|(_, a, _)| a == account));
        let rows: Vec<&(u64, [u8; 32], [u8; 32])> = payers.iter().filter(|(since, ..)| *since > floor).collect();
        // ⭐ A-F339 v3: the newest row not read whole first (the walk goes back one row at a time); once all are, each in turn
        let unread = rows.iter().position(|(_, a, _)| !self.archive_walks.get(a).is_some_and(|w| w.whole));
        let Some((_, account, seed)) = rows.get(unread.unwrap_or(self.archive_at % rows.len().max(1))).copied() else { return false };
        self.archive_at = self.archive_at.wrapping_add(usize::from(unread.is_none()));
        let mut w = self.archive_walks.remove(account).unwrap_or_default();
        let Ok(page) = rpc.signatures_for(&crate::sol::address(&archive_find_key(account)), w.before.as_deref(), LOCATE_PAGE, None) else {
            self.archive_walks.insert(*account, w);
            return false;
        };
        if w.before.is_none() {
            w.top = page.first().map(|(s, ..)| s.clone());
        }
        let (vault, ledger) = (node.vault_here(), node.ledger_here(crate::peg::SOL_PEG_ASSET_ID));
        let own = |giver: &[u8; 32], since: u64, sig: &str| node.peg().vault_coin_key(vault, since, coin) == Some(*giver) || node.reserve_cost_booked(ledger, &cost_key(sig));
        let (mut end, mut learned) = (page.len() < LOCATE_PAGE, false);
        for (sig, ok, _) in &page {
            if w.done.as_deref() == Some(sig.as_str()) {
                end = true;
                break;
            }
            if *ok {
                let Ok(Some(m)) = rpc.transaction_move(sig) else {
                    end = false;
                    break; // not final at this source yet: resumed here next step
                };
                // ⭐ A-F339 v4: a payout of this row naming a replaced row is this row's own word (its key signed it, Solana checked)
                let named = archived_handover(&m, account, seed).filter(|(g, _, since)| own(g, *since, sig)).or_else(|| archived_notice(&m, account, seed));
                if let Some((giver, s, since)) = named.filter(|(_, _, since)| *since >= floor) {
                    // ⭐ A-F339 v4 (Codex's review of 591d0ae1c): a kept row a walk learns again needs no pin (one set before a retire
                    // this node did not see the naming of: `node_files::PayerRows::pin`)
                    if self.payers.trail().contains(&(since, giver)) {
                        self.payers.pin(&book_path(), since, false);
                    }
                    if self.payers.trail_full() && self.payers.walks_back(self.book.obligations.keys()) && !payers.iter().any(|(t, k, _)| *t == since || *k == giver) {
                        end = false;
                        break; // ⭐ A-F339 v3: the trail is full; this hand-over is read again once a row is passed on
                    }
                    learned |= self.payers.adopt(&book_path(), since, giver, s, tip);
                }
            }
            w.before = Some(sig.clone());
        }
        if end {
            w.done = w.top.take().or(w.done);
            w.before = None;
            w.whole = true;
        }
        self.archive_walks.insert(*account, w);
        learned
    }

    fn locate(&mut self, nf: &[u8; 32], payers: &[(u64, [u8; 32], [u8; 32])], rpc: &SolRpc) -> bool {
        let floor = self.payers.walk_floor();
        let unread = payers.iter().any(|(since, key, _)| *since > floor && !self.archive_walks.get(key).is_some_and(|w| w.whole));
        let payers: Vec<(String, [u8; 32])> = payers.iter().map(|(_, key, seed)| (crate::sol::address(key), *seed)).collect();
        let at = self.floor.cursor(nf).and_then(|c| c.split_once('/')).and_then(|(a, b)| Some((payers.iter().position(|(p, _)| p == a)?, b.to_string())));
        let (row, before) = at.map_or((0, None), |(i, b)| (i, (!b.is_empty()).then_some(b)));
        let Some((account, seed)) = payers.get(row) else { return false };
        // CACHE-ONLY: the key the leg's payment carries, derived from this node's own view seed; it moves no chain state
        let reference = crate::sol::address(&crate::node_files::payout_tag(seed, nf));
        let Ok(page) = rpc.signatures_for(&reference, before.as_deref(), LOCATE_PAGE, None) else { return false };
        let (mut last, mut whole) = (before.clone(), true);
        for (sig, ok, _) in &page {
            if *ok {
                match rpc.fee_payer(sig) {
                    Ok(Some(payer)) if payer == *account => {
                        self.floor.follow(&[*nf], sig); // CACHE-ONLY: the vault's own transaction carrying this leg's reference
                        return true;
                    }
                    Ok(Some(_)) => {}
                    _ => {
                        whole = false;
                        break;
                    }
                }
            }
            last = Some(sig.clone());
        }
        let here = Some(format!("{account}/{}", last.unwrap_or_default()));
        let next = if whole && page.len() < LOCATE_PAGE { self.row_searched(nf, account, payers.get(row + 1).map(|(a, _)| format!("{a}/")), here, unread) } else { here };
        let changed = self.floor.cursor(nf) != next.as_deref();
        self.floor.set_cursor(nf, next);
        changed
    }

    /// ⭐ A-F339 v3 — leg `nf`'s search read row `account` to its end this lap: noted ([`Self::slide_trail`] passes a trail row on once
    /// every leg not found has), and the search goes on to the next older row kept (`older`). With none kept it stays where it is
    /// (`here`) while a row searched is not read whole (`unread`: it may still name an older row), else it starts again at the newest,
    /// a new LAP (the payment may not be final at this source yet).
    /// CACHE-ONLY: where this node's own search looks.
    fn row_searched(&mut self, nf: &[u8; 32], account: &str, older: Option<String>, here: Option<String>, unread: bool) -> Option<String> {
        self.passed.entry(account.to_string()).or_default().insert(*nf);
        match older {
            Some(o) => Some(o),
            None if unread => here,
            None => {
                self.lapped = true;
                None
            }
        }
    }

    /// ⭐ A-F339 v3 — THE TRAIL SLIDES (Codex REVIEW of ccb10fcee: "bounded peak state during a long recovery"): a trail row (retired,
    /// or learned from an archive) is passed on once its own hand-overs are read whole (the rows that handed over into it kept; a row
    /// that started at the walk's `floor` or before has none this search needs) and every leg not found (`unfound`) has searched it to
    /// its end this lap (a leg parked on it starts again at the newest row kept: `locate`). So the trail holds the rows still to read or
    /// search, never the history (`walk_archives` learns none while it holds `node_files::PAYER_TRAIL_MAX`). Once a lap ended with the
    /// trail empty, every row is learned again from the live ones. A leg booked before A-F339 v2 has floor 0 here (A-F339 v4:
    /// `PayerRows::refresh`), and a pinned row (this node's own reading found it paid out and unnamed when the chain retired it:
    /// `PayerRows::pin`) is never passed on: no walk learns it again.
    /// `true` when a row was passed on.
    /// CACHE-ONLY: where this node's own search looks; it moves no chain state.
    /// O1-INFINITY-REVIEWED: the trail's rows, each against the legs not found
    fn slide_trail(&mut self, unfound: &[[u8; 32]], floor: u64) -> bool {
        let mut moved = false;
        let again = self.payers.walks_back(self.book.obligations.keys()); // a row passed on can be learned again
        for (since, key) in self.payers.trail().into_iter().filter(|_| again) {
            let account = crate::sol::address(&key);
            let read = since <= floor || self.archive_walks.get(&key).is_some_and(|w| w.whole);
            let searched = unfound.iter().all(|nf| self.passed.get(&account).is_some_and(|p| p.contains(nf)));
            if read && searched && self.payers.pass_on(&book_path(), since) {
                self.passed.remove(&account);
                self.archive_walks.remove(&key);
                moved = true;
            }
        }
        // ⭐ A-F339 v4: a held row (`PayerRows::held`) holds no lap open
        if self.lapped && self.payers.trail().iter().all(|(since, _)| self.payers.held(*since)) {
            self.archive_walks.clear();
            self.passed.clear();
            self.lapped = false;
        }
        moved
    }

    /// ⭐ A-F354 — what this lane's settlement floor may stand on (`node_files::SettleFloor::watch`), read by the runtime after the
    /// payout lane took in the tick's burns and before it ticks this lane: whether nothing of SOL was ever minted on this node's
    /// chain, the node's gap count and SOL's minted mark.
    /// CACHE-ONLY: this node's own record; it decides only its own issuance hold.
    pub fn watch_floor(&mut self, node: &Node) {
        let coin = crate::peg::COIN_SOL_ASSET_ID;
        self.floor.watch(&book_path(), node.coin_untouched(coin), node.payout_gaps(), node.coin_minted_mark(coin));
    }

    /// ⭐ A-F341 v16 (Codex review of 1253e4617, REVIEW 75a86fb22a5c018f: recovery without a new payout or hand-over) — A WITNESS
    /// THIS NODE PAYS FOR ITSELF, while its settlement floor is unknown and no round it sent is in flight (that round's signature
    /// recovers it, `settle`): one transfer of nothing from this node's own Solana account (`node_files::witness_seed`, beside the
    /// book; the operator funds it, and it pays the fee) to an account named by bytes the OS drew for it, so its message and
    /// signature are ones no earlier run made: a transaction first made in this run, landed after every payment the lost record
    /// covered. The vault is untouched, so every reserve reading is exactly as it was. Its signature finalized in this node's own
    /// source (with or without an error: it landed) makes the floor known (`SettleFloor::witnessed`, durable before it lifts the
    /// hold). One in flight; sent again once its blockhash aged out unfinalized. An account short of its fee and its rent-exempt
    /// minimum is named so and stays held. (A-F354: after a gap it does not wait for a round in flight, whose landing no longer
    /// counts.)
    fn witness(&mut self, rpc: &SolRpc) {
        if !self.floor.wants_witness() || (self.floor.own_payout_counts() && self.slots.values().any(|s| s.sent.is_some())) {
            return;
        }
        if let Some(w) = self.floor.witness_in_flight() {
            // aged out first, then read: a witness that finalized between the two reads is still taken
            let aged = rpc.blockhash_valid(&w.lapse).is_ok_and(|valid| !valid);
            match rpc.signature_finalized(&w.id) {
                Ok(Some((_, slot))) => self.floor.witnessed(slot, &book_path()), // CACHE-ONLY: this node's own settlement record, written beside its book
                Ok(None) if aged => self.floor.witness_lapsed(),
                _ => {}
            }
            return;
        }
        let Some(seed) = crate::node_files::witness_seed(&book_path()) else { return };
        let from = crate::sol::public_key(&seed);
        let (Ok(held), Ok(rent)) = (rpc.balance(&crate::sol::address(&from), "finalized"), rpc.rent_exempt_min()) else { return };
        let need = rent.saturating_add(FEE_PER_SIGNATURE);
        if held < need {
            eprintln!("[sol-payout] ⛔ its settlement record lost, this node's own Solana account {} holds {held} lamports and a witness needs {need}: fund it, or the hold waits for this node's next payout", crate::sol::address(&from));
            return;
        }
        let Ok(blockhash) = rpc.latest_blockhash() else { return };
        let mut fresh = [0u8; 32];
        if crate::oscall::os_random(&mut fresh).is_err() {
            return;
        }
        let tx = crate::sol::sign_transaction(&seed, &crate::sol::transfer_message(&from, &fresh, 0, &blockhash));
        let Some(Ok(signature)) = tx.get(1..65).map(<[u8; 64]>::try_from) else { return };
        // ⭐ Codex REVIEW 56ff110f796c7060: kept beside the book first, so a restart follows it and never pays a second; one that
        // never reached Solana lapses once its blockhash ages out. Its id from the exact bytes signed (`sol::signature_id`).
        if !self.floor.witness_sent(crate::node_files::Witness { id: crate::sol::signature_id(&signature), lapse: blockhash }, &book_path()) {
            // never handed over unkept, so no restart can pay for it twice (Codex REVIEW 01d2dec7dc2bfdaa)
            eprintln!("[sol-payout] ⛔ its settlement record lost, the witness could not be kept beside the book, so it was not sent: the hold stays");
            return;
        }
        match rpc.send(&tx) {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line; the transfer is this node's own account's, of nothing, to no one's
            Ok(_) => eprintln!("[sol-payout] its settlement record lost, this node sent a witness of its own source (its own fee; the vault untouched)"),
            Err(e) => eprintln!("[sol-payout] the Solana node did not take the witness: {e}"),
        }
    }

    /// ⭐ A-F359 — THE POLL'S SETTLEMENT: this vault's part moves first, never as a burn's payment ([`Self::settle_part_moves`]; the
    /// lock let go only for a part shown unmoved for good, [`Self::release_dead_part`]), the parts arriving for this vault
    /// ([`Self::check_part_arrivals`]) and what no open slot names any more ([`Self::prune_parts`]); then the rest ([`Self::settle`]).
    /// CACHE-ONLY: settles this node's own book from its own source.
    fn settle_all(&mut self, node: &mut Node, coin: u32, rpc: &SolRpc) {
        let moved = self.settle_part_moves(node, rpc) | self.release_dead_part(node, rpc, coin) | self.check_part_arrivals(node, rpc, coin) | self.prune_parts(node);
        if moved {
            self.save();
        }
        self.settle(node, coin, rpc);
    }

    /// ⭐ A-F359 — THE PART MOVES IN FLIGHT leave this node's slots, no burn released and no lock let go: each round in `slots` that
    /// moves this vault's part is marked one ([`Self::parts`]); one final on this node's own source (by the id it sent or aggregated)
    /// or past its blockhash is dropped. Its fee was recorded as a move's (`record_id`); its lock stays until the part is shown
    /// unmoved for good ([`Self::release_dead_part`]) or its slot closes ([`Self::prune_parts`]). `true` when one left.
    fn settle_part_moves(&mut self, node: &Node, rpc: &SolRpc) -> bool {
        let marked: Vec<[u8; 32]> = self.slots.iter().filter(|(_, s)| Self::part_leg(node, &s.round).is_some()).map(|(id, _)| *id).collect();
        self.parts.extend(marked);
        let done: Vec<[u8; 32]> = self
            .slots
            .iter()
            .filter(|(id, _)| self.parts.contains(*id))
            .filter(|(id, s)| {
                let sig = s.sent.clone().or_else(|| self.known.get(*id).cloned());
                sig.is_some_and(|t| rpc.signature_finalized(&t).ok().flatten().is_some()) || !rpc.blockhash_valid(&s.round.blockhash).unwrap_or(true)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in &done {
            self.slots.remove(id);
            self.known.remove(id);
            self.nonces.retain(|(rid, _), _| rid != id);
        }
        !done.is_empty()
    }

    /// ⭐ A-F359 — THIS CUSTODIAN'S LOCK ON ITS VAULT'S PART, LET GO ONLY ONCE NO MOVE OF THE PART CAN EVER LAND: every round it committed
    /// to (the part rounds' file) is past its blockhash at a slot its own source first answered so (`SolRpc::blockhash_valid_at`), and a whole
    /// search of the part's reference key asked no lower than the highest such slot found no move of the part signed by a row of
    /// this vault ([`Self::scan_part`]). Such a round landed below that slot or never, and a page asked no lower than it holds every
    /// transaction final below it. Only then may this custodian commit to the part's next round, or, the wait over, sign its cancel
    /// (`Node::own_rebalance_sigs` reads this lock). Found moved, the lock stays until the slot closes. `true` when it was let go.
    /// SAFE-FALLBACK: a lock with no round in the file (none is taken without one: `may_commit`) is never let go here.
    fn release_dead_part(&mut self, node: &Node, rpc: &SolRpc, coin: u32) -> bool {
        let here = node.vault_here();
        let (Some(leg), Some(ref_key)) = (rebalance_leg_id(node, here), rebalance_ref(node, here)) else { return false };
        let Some(rounds) = self.part_rounds.get(&leg).filter(|r| !r.is_empty() && self.book.locks.contains_key(&leg)).cloned() else { return false };
        let mut dead = self.part_scans.get(&leg).map(|s| s.dead.clone()).unwrap_or_default();
        let past = rounds.values().all(|bh| dead.contains_key(bh) || matches!(rpc.blockhash_valid_at(bh), Ok((false, at)) if dead.insert(*bh, at).is_none()));
        let context = rounds.values().filter_map(|bh| dead.get(bh)).copied().max().unwrap_or(0);
        self.part_scans.entry(leg).or_default().dead = dead;
        if !past {
            return false;
        }
        let rows = rows_of(node, here, coin);
        if self.scan_part(rpc, leg, &ref_key, context, |m| part_shaped(m, Some(&ref_key)) && rows.contains(&m.keys[0])) != Some(false) {
            return false;
        }
        self.part_rounds.remove(&leg);
        if !self.save_part_rounds() {
            return false;
        }
        self.book.locks.remove(&leg);
        // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line — custody's own move between its own vaults; no user, amount or address
        eprintln!("[sol-payout] no move of the rebalance's SOL part can land any more: this custodian's lock on it is let go");
        true
    }

    /// ⭐ A-F359 — THE POLL'S LOOK FOR THE SOLANA PARTS FOR THIS CUSTODIAN'S VAULT: for each slot naming its vault with a SOL leg, a
    /// finalized move in the history of the part's reference key that a live row of the giving vault signed, shaped as a part move
    /// ([`part_shaped`]), into a live row of this vault, which gained exactly the part by Solana's own record of its balances
    /// (`SolMove::received`). Anyone may name the key; only the giving vault signs for its rows. `true` when one arrived.
    /// CACHE-ONLY: this custodian's own view of Solana; it decides only what THIS custodian signs (the take).
    /// O1-INFINITY-REVIEWED: the slots naming this vault (at most one a giving vault), `PART_SCAN_PAGES` pages each a poll
    fn check_part_arrivals(&mut self, node: &Node, rpc: &SolRpc, coin: u32) -> bool {
        let here = node.vault_here();
        let sol = crate::peg::SOL_PEG_ASSET_ID;
        let incoming: Vec<u32> = node.peg().vault_parts_all().filter(|(_, p)| node.custodian_id().is_some() && p.into == here && p.legs.iter().any(|l| l.asset == sol)).map(|(f, _)| f).collect();
        let own = rows_of(node, here, coin);
        let mut arrived = false;
        for from in incoming {
            let (Some(leg), Some(ref_key), Some(lamports)) = (rebalance_leg_id(node, from), rebalance_ref(node, from), part_lamports(node, from)) else { continue };
            if self.rebalance_seen.contains(&leg) {
                continue;
            }
            let givers = rows_of(node, from, coin);
            let into = |m: &crate::sol::SolMove| part_shaped(m, Some(&ref_key)) && givers.contains(&m.keys[0]) && own.contains(&m.keys[1]) && m.received == Some(lamports);
            if self.scan_part(rpc, leg, &ref_key, 0, into) == Some(true) {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line — custody's own move between its own vaults; no user, amount or address
                eprintln!("[sol-payout] a rebalance's SOL part arrived at this vault");
                self.rebalance_seen.insert(leg);
                arrived = true;
            }
        }
        arrived
    }

    /// ⭐ A-F359 — what no part at rest names any more leaves (its slot was taken or cancelled): a part's lock, its rounds, its search
    /// and its arrival; a lock under no booked burn either is dropped with them. A part's lock lives while its slot is open.
    /// `true` when the book changed.
    /// O1-FOOTPRINT-REVIEWED: what remains is one lock a booked burn, and the parts at rest naming this vault
    fn prune_parts(&mut self, node: &Node) -> bool {
        let held: BTreeSet<[u8; 32]> = node.peg().vault_parts_all().filter_map(|(from, _)| rebalance_leg_id(node, from)).collect();
        let owed = &self.book.obligations;
        let before = (self.book.locks.len(), self.part_rounds.len());
        self.book.locks.retain(|nf, _| owed.contains_key(nf) || held.contains(nf));
        self.part_rounds.retain(|leg, _| held.contains(leg));
        self.part_scans.retain(|leg, _| held.contains(leg));
        self.rebalance_seen.retain(|leg| held.contains(leg));
        self.parts.retain(|id| self.slots.contains_key(id));
        if self.part_rounds.len() != before.1 {
            self.save_part_rounds();
        }
        (self.book.locks.len(), self.part_rounds.len()) != before
    }

    /// ⭐ A-F359 — SEARCH THE HISTORY OF PART `leg`'S REFERENCE KEY `ref_key` for a finalized, succeeded transaction `is_move` accepts:
    /// the pass under way goes on, or one starts asked no lower than slot `context`, at most `PART_SCAN_PAGES` pages a poll, newest
    /// first, down to where the last whole pass started or to the start. `Some(true)` once found (it stays found); `Some(false)` when
    /// a whole pass asked no lower than `context` found none (each such transaction at or below that slot is in it); `None` while no
    /// such pass is whole. A page not answered, or a transaction not final at this source, stops the pass where it stands. Anyone
    /// may name the key in a transaction of their own: only a move `is_move` accepts counts.
    /// CACHE-ONLY: this custodian's own reading of Solana; it decides only what THIS custodian signs.
    /// O1-INFINITY-REVIEWED: `PART_SCAN_PAGES` pages a poll, each signature read once a pass (a whole pass's newest bounds the next)
    fn scan_part(&mut self, rpc: &SolRpc, leg: [u8; 32], ref_key: &[u8; 32], context: u64, is_move: impl Fn(&crate::sol::SolMove) -> bool) -> Option<bool> {
        let mut s = self.part_scans.remove(&leg).unwrap_or_default();
        let addr = crate::sol::address(ref_key);
        if s.found.is_none() && !s.running {
            s = PartScan { running: true, context, top: None, cursor: None, ..s };
        }
        for _ in 0..PART_SCAN_PAGES {
            if s.found.is_some() || !s.running {
                break;
            }
            let Ok(page) = rpc.signatures_for(&addr, s.cursor.as_deref(), LOCATE_PAGE, Some(s.context)) else { break };
            if s.cursor.is_none() {
                s.top = page.first().map(|(sig, _, _)| sig.clone());
            }
            let (mut end, mut stalled) = (page.len() < LOCATE_PAGE, false);
            for (sig, ok, _) in &page {
                if s.upto.as_ref() == Some(sig) {
                    end = true;
                    break;
                }
                if *ok {
                    match rpc.transaction_move(sig) {
                        Ok(Some(m)) if m.ok && is_move(&m) => {
                            s.found = Some(sig.clone());
                            break;
                        }
                        Ok(Some(_)) => {}
                        _ => {
                            stalled = true;
                            break;
                        }
                    }
                }
                s.cursor = Some(sig.clone());
            }
            if s.found.is_none() && !stalled && end {
                s.running = false;
                s.whole = Some(s.context);
                s.upto = s.top.take().or(s.upto.take());
                s.cursor = None;
            }
            if stalled {
                break;
            }
        }
        let verdict = if s.found.is_some() { Some(true) } else { s.whole.filter(|w| *w >= context).map(|_| false) };
        self.part_scans.insert(leg, s);
        verdict
    }

    /// ⭐ A-F359 — Has THIS custodian's own lane committed to a SOL move of vault `from`'s part? Its lock under the part's lock id, kept
    /// until no move of it can land ([`Self::release_dead_part`]) or its slot closes: a custodian signs a part's move or its cancel,
    /// never both (`Node::own_rebalance_sigs`).
    #[must_use]
    pub fn rebalance_signed(&self, node: &Node, from: u32) -> bool {
        rebalance_leg_id(node, from).is_some_and(|id| self.book.locks.contains_key(&id))
    }

    /// ⭐ A-F359 — Did THIS custodian's own source show vault `from`'s SOL part arrive at its vault? ([`Self::check_part_arrivals`])
    #[must_use]
    pub fn rebalance_arrived(&self, node: &Node, from: u32) -> bool {
        rebalance_leg_id(node, from).is_some_and(|id| self.rebalance_seen.contains(&id))
    }

    /// F5: a round whose transaction this node's own source shows FINALIZED with no error is released; a round whose blockhash aged
    /// out unsent is dropped (its legs unlock and ride the next round).
    fn settle(&mut self, node: &mut Node, coin: u32, rpc: &SolRpc) {
        let ids: Vec<[u8; 32]> = self.slots.keys().copied().collect();
        let mut moved = false;
        // A-F319 v12: the released legs whose payment this node's own source shows final, to leave the book after this pass
        let mut covered: Vec<[u8; 32]> = Vec::new();
        for id in ids {
            let Some(s) = self.slots.get(&id).filter(|_| !self.parts.contains(&id)) else { continue }; // a part move settles apart
            let (r, sent) = (s.round.clone(), s.sent.clone());
            // A-F319: the round's id, sent by this node or only aggregated by it (`known`): either way the exact transaction's
            let followed = sent.clone().or_else(|| self.known.get(&id).cloned());
            let done = followed.as_deref().map(|t| rpc.signature_finalized(t).ok().flatten());
            if let Some(Some((_, slot))) = done {
                // A-F319 — CACHE-ONLY: the vault's next reading is taken no lower than this slot, so a lagging source never shows
                // the vault before a payout (or sweep) this node already settled
                // CACHE-ONLY: this node's own source showed this transaction final at `slot`: a payment (`settled`), and since a slot
                // is only ever a round this node started in this run, its id the signature it aggregated from this run's nonces, it
                // also stands for a lost record (`SettleFloor::settled_own`)
                self.floor.settled(slot); // CACHE-ONLY: this node's own issuance-hold floor
                self.floor.settled_own(slot, &book_path()); // CACHE-ONLY: this node's own settlement record, written beside its book
                for nf in &r.legs {
                    self.floor.unfollow(nf); // its id has landed: paid (it leaves below), or failed (it pays nothing)
                }
            }
            match done.map(|d| d.map(|(ok, _)| ok)) {
                Some(Some(true)) => {
                    if !r.legs.is_empty() {
                        let ledger = node.ledger_here(coin);
                        #[cfg(all(test, feature = "pins-harness"))]
                        {
                            self.final_sale = followed.as_deref().zip(done.flatten()).and_then(|(sig, (_, slot))| {
                                settled_sale(&self.book, id, &r.legs, r.fee, sig, slot)
                            });
                            if let Some(sale) = self.final_sale.clone() {
                                use crate::test_census::payouts::{observed, DirectSale};
                                observed(DirectSale::Solana(sale));
                            }
                        }
                        node.queue_own_release(ledger, id, r.legs.clone(), Vec::new());
                        for nf in &r.legs {
                            let _ = node.settle_reserve_release_observed(nf); // CACHE-ONLY: Solana made it final, by this node's own source
                            self.book.obligations.remove(nf);
                            self.book.locks.remove(nf);
                        }
                        eprintln!("[sol-payout] ⭐ SETTLED — a payout round is final on Solana");
                    } else if let Some(tag) = r.source {
                        self.drop_swept(&tag);
                    }
                    self.slots.remove(&id);
                    moved = true;
                }
                Some(Some(false)) => {
                    eprintln!("[sol-payout] ⛔ a round's transaction failed on Solana: its legs are free for the next round");
                    for nf in &r.legs {
                        self.book.locks.remove(nf);
                    }
                    self.slots.remove(&id);
                    moved = true;
                }
                _ if !rpc.blockhash_valid(&r.blockhash).unwrap_or(true) && sent.is_none() => {
                    for nf in &r.legs {
                        self.book.locks.remove(nf);
                        self.floor.unfollow(nf); // its blockhash aged out unlanded: the id can never pay it
                    }
                    self.nonces.retain(|(rid, _), _| *rid != id);
                    self.slots.remove(&id);
                    moved = true;
                }
                _ => {}
            }
        }
        // A-F319 v12/v13 — CACHE-ONLY: a burn the chain released (custodians saw its payout final) stays in the book, OWED, until
        // this node's own source shows the payment that pays it: a live round it sent or aggregated settles above; else the id it
        // follows (kept in the record) is read here; else its payment is searched for by its reference key (`Self::locate`), then
        // followed by that id. No later burn, payment, relay or clock is needed: a quiet chain recovers on its own.
        // CACHE-ONLY: RELEASED is read from this node's applied chain state: the leg's peg-out applied at a height at or below the
        // tip, and pending no more. A release confirmed on chain forgets the nullifier (`PegLedger::release_confirm`), so
        // `is_burned` is no test of it
        let live: BTreeSet<[u8; 32]> =
            self.slots.iter().filter(|(id, s)| s.sent.is_some() || self.known.contains_key(*id)).flat_map(|(_, s)| s.round.legs.iter().copied()).collect();
        let tip = node.tip_height();
        let released: Vec<[u8; 32]> =
            self.book.obligations.iter().filter(|(nf, o)| o.burn_height <= tip && !node.peg().release_pending(nf) && !live.contains(*nf) && !self.tags.dormant(node, nf)).map(|(nf, _)| *nf).collect();
        // A-F319 v13: up to LOCATE_LEGS legs this node follows no id of are searched for, one page each, in turn after the last one
        let unfollowed: Vec<[u8; 32]> = released.iter().filter(|nf| self.floor.followed(nf).is_none()).copied().collect();
        let start = unfollowed.iter().position(|nf| Some(*nf) > self.locate_from).unwrap_or(0);
        // ⭐ A-F339: refreshed every pass, so each row is noted while it is live, before the chain can retire it
        let payers = self.payers_of(node, coin, tip);
        for nf in unfollowed.iter().cycle().skip(start).take(unfollowed.len().min(LOCATE_LEGS)) {
            moved |= self.locate(nf, &payers, rpc);
            self.locate_from = Some(*nf);
        }
        // ⭐ A-F339 v2: while a released leg's payment is unfound, one step back through the hand-overs into the rows searched
        let floor = if unfollowed.is_empty() { u64::MAX } else { self.payers.walk_floor() };
        moved |= self.walk_archives(node, rpc, coin, &payers, floor, tip) | self.slide_trail(&unfollowed, floor);
        for nf in released {
            let Some(sig) = self.floor.followed(&nf).map(str::to_string) else { continue };
            match rpc.signature_finalized(&sig) {
                Ok(Some((true, slot))) => {
                    self.floor.settled(slot); // CACHE-ONLY: this node's own source shows the payment that pays this leg final at `slot`
                    covered.push(nf);
                }
                Ok(Some((false, _))) => {
                    self.floor.unfollow(&nf); // the followed transaction failed: the leg's payment is another, found by its tag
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
        // only the live rounds' ids are kept
        self.known.retain(|id, _| self.slots.contains_key(id));
        if moved {
            self.save();
        }
    }
}

/// The signing set of a round: the first `min` slot commitments by slot order, once that many are in.
fn signing_set(r: &Round, min: u16) -> Option<BTreeMap<Identifier, round1::SigningCommitments>> {
    let mut all: BTreeMap<u16, round1::SigningCommitments> = BTreeMap::new();
    for p in &r.commits {
        for (slot, b) in &p.entries {
            if let Ok(c) = round1::SigningCommitments::deserialize(b) {
                all.entry(*slot).or_insert(c);
            }
        }
    }
    if all.len() < usize::from(min) {
        return None;
    }
    all.into_iter().take(usize::from(min)).map(|(s, c)| Some((frost_sol::slot_id(s)?, c))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inactive_inputs_do_no_work_and_active_inputs_must_be_current() {
        let mut loads = 0;
        let mut load = || { loads += 1; (loads != 2).then_some(loads) };
        assert_eq!(prepare_inputs(None::<u8>, || Some(2), &mut load), None);
        assert_eq!(prepare_inputs(Some(1), || None::<u8>, &mut load), None);
        assert_eq!(prepare_inputs(Some(1), || Some(2), &mut load), Some((1, 2, 1)));
        assert_eq!(prepare_inputs(Some(1), || Some(2), &mut load), None);
        assert_eq!(prepare_inputs(Some(1), || Some(2), &mut load), Some((3, 2, 1)));
    }

    /// ⭐ B4-SIGN PIN — A SOLANA ROUND MEANS ONLY WHAT THE SIGNER'S OWN BOOK OWES: payouts rebuilt from the book are each a release less
    /// its share of the fee (so the vault never pays more than the burns released), a leg the book does not hold or a share above its
    /// bound is refused, a round's shape is bounded at decode, and a sweep is never mixed with legs.
    /// TWO-PARTY-REVIEWED: one custodian's arithmetic; the cross-node claim is the sol-bridge check (row B4-ROW).
    #[test]
    fn a_solana_round_pays_exactly_what_the_book_owes() {
        let mut book = SolBook::default();
        let to = crate::sol::address(&[9u8; 32]);
        book.obligations.insert([1; 32], SolObligation { release_lamports: 1_000_000_000, redeem_to: to.clone(), burn_height: 1, pay_after: 0 });
        book.obligations.insert([2; 32], SolObligation { release_lamports: 20_000, redeem_to: to, burn_height: 1, pay_after: 0 });
        let p = payouts_of(&book, &[[1; 32]], 5_000).unwrap();
        assert_eq!(p, vec![([9u8; 32], 999_995_000)]);
        assert!(payouts_of(&book, &[[1; 32], [2; 32]], 5_000).is_some());
        assert_eq!(payouts_of(&book, &[[2; 32]], 15_000), None, "⛔ a fee share above half its release");
        assert_eq!(payouts_of(&book, &[[3; 32]], 5_000), None, "⛔ a leg the book does not owe");
        let r = Round { vault: 0, since_tick: 1, coin: 5, to_since: 1, source: None, legs: vec![[1; 32], [2; 32]], sweep_lamports: 0, blockhash: [4; 32], fee: 5_000, archive: None, names: None, commits:vec![], shares: vec![] };
        assert_eq!(Round::decode(&r.encode()), Some(r.clone()));
        let mixed = Round { source: Some([7; 32]), ..r.clone() };
        assert_eq!(Round::decode(&mixed.encode()), None, "⛔ a sweep that also names burns");
        let unsorted = Round { legs: vec![[2; 32], [1; 32]], ..r.clone() };
        assert_eq!(Round::decode(&unsorted.encode()), None, "⛔ legs out of order");
        assert_ne!(Round { fee: 5_001, ..r.clone() }.id(), r.id(), "the fee is part of what is signed");
        let m = crate::sol::transfers_message(&[1u8; 32], &p, &[], &[4u8; 32]);
        assert_eq!(m[0..3], [1, 0, 1], "one signer, the vault, pays the fee");
        let tagged = crate::sol::transfers_message(&[1u8; 32], &p, &[[5u8; 32]], &[4u8; 32]);
        assert_eq!(tagged[0..3], [1, 0, 2], "A-F319 v13: the reference key is one more read-only account");
    }

    /// ⭐ PILLAR 11 PIN — A ROUND SIGNS OVER ITS FIRST `min` COMMITMENTS BY SLOT, AND ITS MESSAGE IS ONLY WHAT THE BOOK OWES:
    /// `signing_set` takes the first `min` distinct slots in slot order (a slot's first commitment wins, an entry that does not
    /// decode is skipped) and gives none until `min` are in; `message_of` is the vault paying the book's legs, or the deposit
    /// account of the round's tag sweeping into the vault, and nothing for a leg the book does not owe or an empty sweep.
    /// TWO-PARTY-REVIEWED: one custodian's view of a round; the members' exchange is the sol-bridge check (row B4-ROW).
    #[test]
    fn pillar11_a_round_signs_its_first_min_commitments_and_only_its_book() {
        let (shares, public) = keys::generate_with_dealer(5, 3, keys::IdentifierList::Default, &mut frost_sol::OsEntropy).expect("a dealt key");
        let commit_of = |slot: u16| -> Vec<u8> {
            let share = frost_sol::slot_id(slot).and_then(|id| shares.get(&id)).expect("a dealt slot");
            round1::commit(share.signing_share(), &mut frost_sol::OsEntropy).1.serialize().expect("a commitment serializes")
        };
        let part = |member: u8, entries: Vec<(u16, Vec<u8>)>| Part { member: [member; 32], entries, pubkey: Vec::new(), sig: Vec::new() };
        let first_of_2 = commit_of(2);
        let mut r = Round { vault: 0, since_tick: 1, coin: 5, to_since: 1, source: None, legs: vec![[1; 32]], sweep_lamports: 0, blockhash: [4; 32], fee: 5_000, archive: None, names: None, commits:vec![], shares: vec![] };
        r.commits = vec![part(1, vec![(3, commit_of(3)), (2, first_of_2.clone()), (9, vec![1, 2, 3])]), part(2, vec![(2, commit_of(2))])];
        assert!(signing_set(&r, 3).is_none(), "⛔ two distinct slots are not a set of three (the undecodable entry counts for nothing)");
        r.commits.push(part(3, vec![(0, commit_of(0)), (4, commit_of(4))]));
        let set = signing_set(&r, 3).expect("four slots in, three taken");
        let ids: Vec<Identifier> = set.keys().copied().collect();
        let want: Vec<Identifier> = [0u16, 2, 3].iter().filter_map(|s| frost_sol::slot_id(*s)).collect();
        assert_eq!(ids, want, "the first three slots in slot order");
        let two = frost_sol::slot_id(2).and_then(|id| set.get(&id)).and_then(|c| c.serialize().ok());
        assert_eq!(two, Some(first_of_2), "a slot's first commitment wins");
        assert_eq!(signing_set(&r, 4).map(|s| s.len()), Some(4));
        assert!(signing_set(&r, 5).is_none(), "⛔ never fewer than min");

        let mut book = SolBook::default();
        book.obligations.insert([1; 32], SolObligation { release_lamports: 1_000_000_000, redeem_to: crate::sol::address(&[9u8; 32]), burn_height: 1, pay_after: 0 });
        let group = *public.verifying_key();
        let vault = [7u8; 32];
        // CACHE-ONLY: the test reads this custodian's own book (rebuilt from the chain's burns); nothing here moves value
        let pays = payouts_of(&book, &r.legs, r.fee).expect("the book owes the leg");
        let seed = [8u8; 32];
        // CACHE-ONLY: the reference key the leg's transfer carries (test)
        let refs = [crate::node_files::payout_tag(&seed, &[1; 32])];
        assert_eq!(message_of(&book, &r, &vault, &group, &seed, None, None), Some(crate::sol::transfers_message(&vault, &pays, &refs, &r.blockhash)), "the vault pays the book's legs, each with its reference key");
        let unowed = Round { legs: vec![[3; 32]], ..r.clone() };
        assert_eq!(message_of(&book, &unowed, &vault, &group, &seed, None, None), None, "⛔ a leg the book does not owe signs nothing");
        let sweep = Round { source: Some([6; 32]), legs: vec![], sweep_lamports: 70_000, ..r.clone() };
        let from = frost_sol::deposit_account(&group, &[6; 32]).expect("a deposit account");
        assert_eq!(message_of(&book, &sweep, &vault, &group, &seed, None, None), Some(crate::sol::transfers_message(&from, &[(vault, 70_000)], &[], &r.blockhash)), "a sweep moves the deposit into the vault");
        assert_eq!(message_of(&book, &Round { sweep_lamports: 0, ..sweep }, &vault, &group, &seed, None, None), None, "⛔ an empty sweep signs nothing");
    }

    /// PILLAR 11 (S-UNTESTED, lane speed5-tests, 2026-12-10): `contribute` adds NOTHING to a round its own judge refuses — a round
    /// for another vault, one from another key row (`since_tick`), one whose fee is past the ceiling: no commitment, no share, no
    /// lock and no nonce, and the Solana source is never asked (each refusal comes before the first read; the source here is a port
    /// nothing listens on). The member's real commitments and shares over a round it accepts are the sol-bridge check (B4-ROW).
    /// TWO-PARTY-REVIEWED: one member's refusal; the exchange between members is the sol-bridge check.
    /// LOCAL-STORAGE-REQUIRED: a genesis node's own temp datadir, nothing read back as authority
    /// bound: one genesis node's files, removed when the test ends
    #[test]
    fn a_member_commits_nothing_to_a_round_its_own_judge_refuses() {
        let dir = std::env::temp_dir().join(format!("usdm_sol_contribute_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        crate::persist::with_thread_node_files_for_test(Some((dir.clone(), 47_304)), || {
            let node = Node::new(crate::block::genesis_block()).expect("a genesis node");
            let (shares, public) = keys::generate_with_dealer(3, 2, keys::IdentifierList::Default, &mut frost_sol::OsEntropy).expect("a dealt key");
            let mine: BTreeMap<u16, keys::KeyPackage> = (0u16..2)
                .map(|s| {
                    let share = frost_sol::slot_id(s).and_then(|id| shares.get(&id)).expect("a dealt slot").clone();
                    (s, keys::KeyPackage::try_from(share).expect("a key package"))
                })
                .collect();
            let k = Keys { vault: 0, coin: 5, since_tick: 1, group: *public.verifying_key(), account: [7; 32], public, mine, min: 2, seed: [8; 32] };
            let rpc = SolRpc::at("http://127.0.0.1:9").expect("a source on a port nothing listens on");
            let mut lane = SolPayoutLane::new();
            let ok = Round { vault: 0, since_tick: 1, coin: 5, to_since: 1, source: None, legs: vec![[1; 32]], sweep_lamports: 0, blockhash: [4; 32], fee: 5_000, archive: None, names: None, commits:vec![], shares: vec![] };
            let fee_ceiling = FEE_PER_SIGNATURE.saturating_mul(crate::btc_payout::FEE_CEIL_MULTIPLE);
            for mut refused in [Round { vault: 1, ..ok.clone() }, Round { since_tick: 2, ..ok.clone() }, Round { fee: fee_ceiling + 1, ..ok }] {
                let before = refused.clone();
                let cur = Dest { vault: k.vault, coin: k.coin, since_tick: k.since_tick, account: k.account };
                assert!(!lane.contribute(&mut refused, &node, &k, &cur, &rpc, (&[], &[])), "⛔ a refused round grew");
                assert_eq!(refused, before, "⛔ a refused round was given a commitment or a share");
            }
            assert!(lane.book.locks.is_empty() && lane.nonces.is_empty(), "⛔ a refused round locked a leg or drew a nonce");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
