// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ B3-E4 — THE ETHEREUM PAYOUT LANE: how a burn of USDm owed in ether is paid from the vault contract, signed by the
//! custodians' own keys and observed paid by each of them at Ethereum's finalized block (EXTERNAL-CHAIN code, the
//! Ethereum twin of `btc_payout` and `xmr_payout`; audit docs/BRIDGE-ETH-WIRING-DEEP-AUDIT-20261128.md E4).
//!
//! THE SHAPE (BORROWED: this chain's own Monero lane, `xmr_payout`, and Safe's `checkNSignatures`). The proposer of the
//! slot (`btc_payout::PROPOSER_SLOT_MS`, rotated over the vault's sorted members by finalized chain time, so no one node's
//! silence holds a payout) gossips a ROUND naming the burns it pays (their nullifiers), the vault's epoch, Ethereum's
//! chain id and the refund cap. NO DESTINATION AND NO AMOUNT RIDES THE MESH (DB-110): every custodian rebuilds the
//! payouts from ITS OWN book (`payouts_of`), so a round can only name burns, and a custodian whose book does not owe
//! exactly those burns signs nothing. A custodian that agrees signs the contract's own digest (`eth_vault::pay_digest`)
//! with its own Ethereum key (its registered custody point plus a public tweak, `eth_vault::custodian_signing_key`) and
//! adds the signature to the round; the round is relayed while it grows. When the signed weight reaches the set's
//! threshold, the proposer (or, a slot later, any signer) sends `pay` to the vault from its own account; the vault
//! repays its gas inside the cap every signer signed.
//!
//! THE GUARDS, the Bitcoin lane's (`btc_payout` F1–F7), each read on this custodian's OWN chain and OWN source:
//!   F1 a burn is paid only from a block the chain made final (`Node::payout_final_height`) and only after its sealed
//!      pay-after; F2 the vault's code at the finalized block is this release's (`eth_vault::VAULT_RUNTIME_CODE_HASH`) and
//!      its signer set's hash is the one this node derives from its chain's key record at the vault's epoch; F4 one
//!      signature per burn: a burn signed into one round is locked to it (`EthBook::locks`), and the contract refuses a
//!      second payout of any id for ever (`paid`); F5 the release is recorded when THIS node's own source shows every id
//!      PAID at Ethereum's finalized block, never on a send or a signature count; F7 the refund cap is at most
//!      `btc_payout::FEE_CEIL_MULTIPLE` times this node's own fee reading over the call's gas bound, and it is paid by
//!      the burns themselves (each payout is its release minus its share of the cap, a share at most a
//!      `btc_payout::FEE_SHARE_MAX_DIVISOR`-th of it), so the vault never pays out more than the burns released.
//!
//! §9.6 (a lane, not a door): nothing here enters consensus state except through the release object
//! (`Node::queue_own_release` → `Class::ReleaseConfirm`, two thirds of the vault's custody). (3) value: the contract pays
//! only on the set's signed weight, only ids it has never paid, and only from ether free of set-aside amounts. (4) replay:
//! the contract's `paid` set and this book's locks. (5) work: a round is at most `eth_vault::PAYOUTS_MAX` legs and
//! `eth_vault::SIGNERS_MAX` signatures, refused past them at decode. (7) SCALE: one round per slot per vault; its bytes,
//! its signatures and its gas are bounded by one vault's size (sixteen), whatever the bonded set; more nodes are more
//! vaults. (8) AI RESISTANT: (c) keys, as a threshold: two thirds of the vault's bond weight, each signing only a digest
//! its own node rebuilt from its own book, chain and source; a lying proposer gains nothing (a round is only burns, and a
//! burn not owed is refused), and a lying source misleads only its own custodian.
//! LONG-TERM: the book holds one row per burn the chain still says is owed and sheds it at settlement; the rounds map
//! holds the rounds in flight and drops a round once settled or once none of its burns is owed.
//! ⭐ A RE-KEY (A-F334, A-F336 for Ether). A key take gives the vault a new contract (`eth_vault::key_vault` of the new row's
//! members); the replaced row's contract keeps its ether until its OWN set hands it over ([`Handover`]): one payout of all its free
//! ether, read at one finalized block, to the current row's contract, with no refund (the sender pays its gas, as for a sweep or a
//! deployment), so nothing of the reserve is spent or left behind by it. That row's members, one that left the vault included (it
//! signs with its key in that row's set), propose it in turn and send it; a round signed on that row before the re-key is paid there
//! first and settles there; new rounds go to the current row. A replaced key may retire once nothing waits for its sweep, nothing in
//! flight goes through its contract, and what the contract still holds is zero or dust: under what a hand-over costs and not needed
//! to cover what the vault owes ([`contract_empty`]). So a gift of one wei to it never holds a key alive, and no reserve is abandoned.
//! A deposit booked to that row's contract is swept on that row's turns by its members too, and every node drops a swept deposit
//! from its book. A round on that row its contract can no longer pay (a hand-over emptied it) is let go and its burns proposed again
//! on the current row. A replaced key reads empty only while the vault is whole without it, so a deposit only its departed members
//! booked keeps it alive until they sweep it (their collateral returns only once no alive key names them). ⭐ A-F334 v3: a released
//! burn no live row shows paid is found by its payout id in Ethereum's logs (`locate`): any payment of the vault's own code to its
//! recipient settles it, so no row is known or kept for it, and a node that restarted, joined, or adopted a state past the paying
//! row's whole life recovers on its own.
//! SAFE-FALLBACK: a released burn whose payment this node's own source has not shown stays owed (held, the stricter verdict).
//! CLASSICAL-BRIDGE-ENDPOINT: the signature is Ethereum's own (`eth_vault::sign`), the foreign chain's endpoint.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::eth_rpc::EthRpc;
use crate::eth_vault::{self, Address, Payout, Sig, SignerSet};
use crate::node::Node;
use crate::protocol::WireMsg;

/// The lane's poll: the Bitcoin lane's own cadence (`btc_payout::PAYOUT_POLL_MS`).
pub const ETH_PAYOUT_POLL_MS: u64 = crate::btc_payout::PAYOUT_POLL_MS;
/// Gas of one `pay` call, as a bound: a base, each payout and each signature check (eth_vault's module SCALE paragraph:
/// about 60,000 a payout and 6,000 a signature; the base covers the call, the sweep loop and the refund).
pub const GAS_BASE: u64 = 80_000;
pub const GAS_PER_PAYOUT: u64 = 60_000;
pub const GAS_PER_SIG: u64 = 6_000;
/// ⭐ A-F341 v16 — a witness's gas (`EthPayoutLane::witness`): a plain transfer to an account with no code costs exactly this.
pub const WITNESS_GAS: u64 = 21_000;

/// One burn's ether obligation, as THIS custodian opened it from the block that carried the burn (atoms are gwei).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthObligation {
    pub release_atoms: u64,
    pub redeem_to: String,
    pub burn_height: u64,
    /// §BR-1: the sealed pay-after, chain-time ms (`btc_payout::Obligation::pay_after`).
    pub pay_after: u64,
}

/// The custodian's ether book: the burns it owes and the one round it signed each into (F4).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EthBook {
    pub obligations: BTreeMap<[u8; 32], EthObligation>,
    pub locks: BTreeMap<[u8; 32], [u8; 32]>,
    /// ⭐ B3-SWEEP: every minted deposit still to sweep into its vault, by its tag: (the vault's contract, the one-time address).
    /// A row leaves when this node's own source shows the address empty with its forwarder standing (swept).
    /// O1-INFINITY-REVIEWED: one row per minted deposit not yet swept; the sweep empties it within a slot or two.
    pub deposits: BTreeMap<[u8; 32], (Address, Address)>,
}

/// One signature as the round carries it (the contract's `Sig`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundSig {
    pub index: u32,
    pub v: u8,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

/// A payout round as it rides the mesh: burns, never destinations or amounts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Round {
    pub vault: u32,
    pub epoch: u64,
    pub chain_id: u64,
    /// the burns it pays, by nullifier, ascending, no burn twice
    pub legs: Vec<[u8; 32]>,
    pub refund_cap_wei: u128,
    /// ascending by signer index, no index twice
    pub sigs: Vec<RoundSig>,
}

impl Round {
    /// The round's name: everything its signers sign over (the signatures excluded).
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("musdm.eth.payout.round.v1");
        h.update(&self.vault.to_le_bytes());
        h.update(&self.epoch.to_le_bytes());
        h.update(&self.chain_id.to_le_bytes());
        h.update(&(self.legs.len() as u32).to_le_bytes());
        for l in &self.legs {
            h.update(l);
        }
        h.update(&self.refund_cap_wei.to_le_bytes());
        *h.finalize().as_bytes()
    }

    /// ⭐ A-F336 (ETH) — the round's name ON ONE CONTRACT: what a slot and a lock (F4) are held under. The same burns on two rows'
    /// contracts are two rounds (each digest binds its contract), so a burn locked to one is never signed into the other.
    #[must_use]
    pub fn key_on(&self, contract: &Address) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("musdm.eth.payout.round.on.v1");
        h.update(&self.id());
        h.update(contract);
        *h.finalize().as_bytes()
    }

    /// Bounded and in its one shape, or `None` (a round past the bounds is never decoded into work).
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Round> {
        let r: Round = crate::chain_object::decode_exact(bytes)?;
        let legs_ok = !r.legs.is_empty() && r.legs.len() <= eth_vault::PAYOUTS_MAX && r.legs.windows(2).all(|w| w[0] < w[1]);
        let sigs_ok = r.sigs.len() <= eth_vault::SIGNERS_MAX && r.sigs.windows(2).all(|w| w[0].index < w[1].index);
        (legs_ok && sigs_ok).then_some(r)
    }

    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        postcard::to_allocvec(self).ok()
    }

    fn contract_sigs(&self) -> Vec<Sig> {
        self.sigs.iter().map(|s| Sig { index: s.index, v: s.v, r: s.r, s: s.s }).collect()
    }
}

/// The id the vault records a burn's payout under: the burn's nullifier under this lane's domain. One burn, one id, so the
/// contract's `paid` set refuses a second payout of it whichever round carries it.
#[must_use]
pub fn payout_id(nf: &[u8; 32]) -> [u8; 32] {
    let mut m = b"musdm.eth.payout.id.v1".to_vec();
    m.extend_from_slice(nf);
    eth_vault::keccak(&m)
}

/// Each leg's share of the refund cap: the cap split evenly, rounded up, so the shares cover it.
#[must_use]
pub fn fee_share_wei(refund_cap_wei: u128, legs: usize) -> Option<u128> {
    let n = u128::try_from(legs).ok().filter(|n| *n > 0)?;
    Some(refund_cap_wei.div_ceil(n))
}

/// ⭐ A-F334 v3 — whether `wei` sent (or set aside) to a burn's recipient is at least what a custodian round pays it for a release of
/// `release_atoms`: the release less a fee share of at most a `FEE_SHARE_MAX_DIVISOR`-th of it (the bound the round function signs).
/// CACHE-ONLY: a comparison this node makes on its own reading of a foreign payment; it moves no chain state.
#[must_use]
pub fn paid_enough(wei: u128, release_atoms: u64) -> bool {
    let release = eth_vault::wei_of_atoms(release_atoms);
    wei > 0 && wei >= release - release / u128::from(crate::btc_payout::FEE_SHARE_MAX_DIVISOR)
}

/// ⭐ THE PAYOUTS A ROUND MEANS, FROM THIS CUSTODIAN'S OWN BOOK: for each leg, the id, the redeemer's address and the
/// release minus the leg's share of the refund cap. `None` when any leg is not in the book, an address does not parse, a
/// share is more than a `FEE_SHARE_MAX_DIVISOR`-th of its release, or a payout would be empty: a round this book does
/// not owe exactly is signed by nobody holding this book.
/// CACHE-ONLY: the payouts this node's own book owes for a round's legs; custodians sign them, the chain moves nothing here
#[must_use]
pub fn payouts_of(book: &EthBook, legs: &[[u8; 32]], refund_cap_wei: u128) -> Option<Vec<Payout>> {
    let share = fee_share_wei(refund_cap_wei, legs.len())?;
    let mut out = Vec::with_capacity(legs.len());
    for nf in legs {
        let ob = book.obligations.get(nf)?;
        let to = eth_vault::parse_address(&ob.redeem_to)?;
        let release = eth_vault::wei_of_atoms(ob.release_atoms);
        if share.saturating_mul(u128::from(crate::btc_payout::FEE_SHARE_MAX_DIVISOR)) > release {
            return None;
        }
        let wei = release.checked_sub(share).filter(|w| *w > 0)?;
        out.push(Payout { id: payout_id(nf), to, wei });
    }
    Some(out)
}

/// ⭐ A-F341 v15 (ETH) — THE BLOCK AT WHICH THIS NODE'S OWN SOURCE SHOWS FINAL A PAYOUT IT SENT IN THIS RUN (`sent`), mined or
/// reverted. A payout send is signed with a nonce the OS freshened for it (`Tx1559::sign_fresh`): its hash is one no earlier run's
/// transaction had, even where a lagging source gave a nonce an earlier run already used, so its final receipt shows this node's
/// source has reached past every block it saw before this run (`SettleFloor::settled_own`). The fee, the cap and the balance a
/// sender must hold are those of any send. (A hand-over is never sent while the floor is unknown: its judge reads the floor.)
fn own_final(rpc: &EthRpc, sent: Option<[u8; 32]>, n: u64) -> Option<u64> {
    rpc.receipt(&sent?).ok().flatten().map(|r| r.block_number).filter(|b| *b <= n)
}

/// The gas bound of a `pay` call of `legs` payouts checked against `sigs` signatures.
#[must_use]
pub fn gas_bound(legs: usize, sigs: usize) -> u64 {
    GAS_BASE.saturating_add(GAS_PER_PAYOUT.saturating_mul(legs as u64)).saturating_add(GAS_PER_SIG.saturating_mul(sigs as u64))
}

/// F7: the most a refund cap may be, from this node's own fee reading `(base, tip)` per gas: the fee a block a little
/// above today's base would ask (twice the base, plus the tip), over the call's gas bound, times `FEE_CEIL_MULTIPLE`.
#[must_use]
pub fn refund_ceiling_wei(base: u128, tip: u128, legs: usize, signers: usize) -> u128 {
    let per_gas = base.saturating_mul(2).saturating_add(tip);
    per_gas.saturating_mul(u128::from(gas_bound(legs, signers))).saturating_mul(u128::from(crate::btc_payout::FEE_CEIL_MULTIPLE))
}

/// What one round in flight holds on this node.
#[derive(Clone, Debug)]
struct Slot {
    round: Round,
    /// ⭐ A-F336 (ETH): the contract of the live row it is signed on (a round signed before a re-key is paid by its own row)
    row: Address,
    /// when this node first held a passing round (the backup sender waits a slot past it)
    passing_since_ms: Option<u64>,
    sent: Option<[u8; 32]>,
    /// ⭐ A-F359: the round is this vault's Ether part move (`EthPayoutLane::part_move`), no burn: settled without a release
    part: bool,
}

/// ⭐ A-F334 (ETH) — A REPLACED ROW'S HAND-OVER as it rides the mesh: ONE payout of all of the replaced contract's free ether, read at
/// one finalized block, to the current row's contract, signed by the replaced row's own set with no refund (the sender pays its gas).
/// Every signer reads both contracts from its own chain and the amount from its own source; a second send is refused by `paid`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handover {
    pub vault: u32,
    pub chain_id: u64,
    pub epoch: u64,
    /// the replaced row's contract
    pub from: Address,
    /// the current row's contract
    pub to: Address,
    /// the finalized block the amount is read at
    pub at_block: u64,
    /// all of the replaced contract's ether beyond `owedTotal` at `at_block`
    pub wei: u128,
    /// ascending by signer index, no index twice
    pub sigs: Vec<RoundSig>,
}

impl Handover {
    /// The payout id the replaced contract records it under, and its name: everything signed but the signatures.
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        let mut m = b"musdm.eth.handover.id.v1".to_vec();
        m.extend_from_slice(&self.vault.to_le_bytes());
        m.extend_from_slice(&self.chain_id.to_le_bytes());
        m.extend_from_slice(&self.from);
        m.extend_from_slice(&self.to);
        m.extend_from_slice(&self.at_block.to_le_bytes());
        m.extend_from_slice(&self.wei.to_le_bytes());
        eth_vault::keccak(&m)
    }

    fn payouts(&self) -> Vec<Payout> {
        vec![Payout { id: self.id(), to: self.to, wei: self.wei }]
    }

    /// The digest its signers sign: the contract's own `pay` digest of its one payout, no sweep, no refund.
    fn digest(&self) -> [u8; 32] {
        eth_vault::pay_digest(self.chain_id, &self.from, self.epoch, &self.payouts(), &[], 0)
    }

    /// Bounded and in its one shape, or `None`.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Handover> {
        let h: Handover = crate::chain_object::decode_exact(bytes)?;
        (h.wei > 0 && h.sigs.len() <= eth_vault::SIGNERS_MAX && h.sigs.windows(2).all(|w| w[0].index < w[1].index)).then_some(h)
    }

    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        postcard::to_allocvec(self).ok()
    }

    fn contract_sigs(&self) -> Vec<Sig> {
        self.sigs.iter().map(|s| Sig { index: s.index, v: s.v, r: s.r, s: s.s }).collect()
    }
}

/// What one hand-over in flight holds on this node.
#[derive(Clone, Debug)]
struct HSlot {
    h: Handover,
    /// when this node first held it passing (the backup sender waits a slot past it)
    passing_since_ms: Option<u64>,
    sent: Option<[u8; 32]>,
}

/// ⭐ A-F334 (ETH) — one live key row of this node's vault as Ethereum sees it: the contract its members derive and its signer set.
/// Rows whose members derive the same contract are one row (the same contract carries on), current when either is.
#[derive(Clone, Debug)]
struct Row {
    set: SignerSet,
    addr: Address,
    current: bool,
}

/// ⭐ A-F334 (ETH) — one finalized block's reading of the vault's ether across its live rows, by this node's own source.
struct Reading {
    /// what the vault owes, in atoms: the reserve plus every booked burn no live row's contract shows paid at the block
    owed: u128,
    /// each live row's contract: its ether beyond what `owedTotal` sets aside
    free: BTreeMap<Address, u128>,
    /// each live row's contract: what still waits at its booked deposits' one-time addresses
    waiting: BTreeMap<Address, u128>,
}

impl Reading {
    /// What the vault holds outside contract `except` (`None`: every live row), in atoms: each contract's ether beyond `owedTotal` and
    /// what waits at its booked deposit addresses. THE ONE SUM the solvency verdict and the merge's coins-first reading take.
    fn seen_atoms_without(&self, except: Option<&Address>) -> u128 {
        let seen = self.free.iter().chain(self.waiting.iter()).filter(|(a, _)| Some(*a) != except).fold(0u128, |s, (_, w)| s.saturating_add(*w));
        seen / eth_vault::WEI_PER_ATOM
    }

    /// Whether what the vault owes is more than it holds outside contract `except` (`None`: counting every live row).
    fn short_without(&self, except: Option<&Address>) -> bool {
        crate::peg::reserve_short(self.owed, self.seen_atoms_without(except), 0)
    }
}

fn book_path() -> PathBuf {
    // a per-node file in the node's state directory under the port this process serves (the Monero lane's rule, DB-341)
    crate::persist::state_dir().join(format!("eth-book-{}.bin", crate::persist::lane_file_tag()))
}

// The reserve journey has exactly one burn. Retain its local pricing
// before the settled book entry is removed. No disk or consensus state.
#[cfg(all(test, feature = "pins-harness"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FinalSale {
    pub burn: [u8; 32],
    pub contract: Address,
    pub recipient: Address,
    pub gross: u128,
    pub cost: u128,
    pub net: u128,
    pub round: [u8; 32],
}

#[cfg(all(test, feature = "pins-harness"))]
fn final_ether_sale(book: &EthBook, round: &Round, contract: Address) -> Option<FinalSale> {
    let [burn] = round.legs.as_slice() else { return None };
    let gross = eth_vault::wei_of_atoms(book.obligations.get(burn)?.release_atoms);
    let payment = payouts_of(book, &round.legs, round.refund_cap_wei)?.pop()?;
    Some(FinalSale {
        burn: *burn, contract, recipient: payment.to, gross, cost: round.refund_cap_wei,
        net: payment.wei, round: round.id(),
    })
}

/// The lane.
pub struct EthPayoutLane {
    #[cfg(all(test, feature = "pins-harness"))]
    pub final_sale: Option<FinalSale>,
    book: EthBook,
    book_path: PathBuf,
    slots: BTreeMap<[u8; 32], Slot>,
    last_poll_ms: u64,
    /// B3-DEPLOY: when this node last sent a vault's deployment, by its address (one try a slot)
    deploy_sent_ms: BTreeMap<Address, u64>,
    /// A-F319 — CACHE-ONLY: the settlement floor (`node_files::SettleFloor`): the finalized block at which this node's own source
    /// showed the last burn it dropped `paid`; the solvency reading refuses a finalized block below it. Kept beside the book,
    /// written before it; a released burn stays owed until this node's own source shows its `paid` id (v12); unknown (HELD) only
    /// when its record is missing (an ETH book of a build before floors). It decides only this node's own issuance hold.
    floor: crate::node_files::SettleFloor,
    /// ⭐ A-F334 (ETH) — CACHE-ONLY: the hand-overs in flight, by id: at most one a replaced contract (one read at a later block
    /// replaces it), dropped once paid or once its contract is no longer a live replaced row's.
    /// O1-FOOTPRINT-REVIEWED: at most `peg::VAULT_KEYS_ALIVE_MAX` entries, one a live replaced row of this node's vault.
    handovers: BTreeMap<[u8; 32], HSlot>,
    /// ⭐ A-F334 v3 — CACHE-ONLY: the last released burn whose payment [`Self::locate`] searched for, so each poll takes the next ones.
    locate_from: Option<[u8; 32]>,
    /// ⭐ A-F340 — each booked burn's set nullifier, beside the book (`node_files::BurnTags`): a burn an adopt abandoned is dormant.
    /// O1-FOOTPRINT-REVIEWED: one tag per leg the book holds, the others dropped at each write
    tags: crate::node_files::BurnTags,
    /// ⭐ A-F351 — the deposits this node saw swept for good whose release the chain still owes (`node_files::SweptDeposits`)
    /// O1-FOOTPRINT-REVIEWED: one id per swept deposit until its release is applied (deposits in flight)
    swept: crate::node_files::SweptDeposits,
    /// ⭐ A-F358 — CACHE-ONLY: what a poll of this node's own source showed its vault holding, in atoms, with that poll's time
    /// ([`Self::coins_seen`] answers only for the latest poll)
    seen: Option<(u64, u128)>,
    /// ⭐ A-F359 — CACHE-ONLY: the Ether parts for this node's vault its own source showed paid to one of its rows, by leg id, and
    /// the blocks each search for one has read (the lowest and the highest, every block between read once); both only for the slots
    /// naming this vault ([`Self::check_rebalance_arrivals`]).
    /// O1-FOOTPRINT-REVIEWED: at most one entry a slot naming this vault (one part at rest a giving vault)
    rebalance_seen: BTreeSet<[u8; 32]>,
    rebalance_cursor: BTreeMap<[u8; 32], (u64, u64)>,
}

/// ⭐ A-F334 v3 — the released burns no live row shows paid that one poll searches Ethereum's logs for, one page each.
pub const LOCATE_LEGS: usize = 4;
/// ⭐ A-F334 v3 — the blocks one page of that search covers (an `eth_getLogs` range a public endpoint answers).
pub const LOG_PAGE_BLOCKS: u64 = 5_000;

impl Default for EthPayoutLane {
    fn default() -> Self {
        Self::new()
    }
}

/// ⭐ A-F334 — THE ONE RULE for a replaced key's contract: nothing booked to it still waits for its sweep (`waiting`), nothing this
/// node pays or settles through it is in flight (`busy`), and the ether it holds beyond what `owedTotal` sets aside for redeemers
/// (`free_wei`) is zero or is not [`handover_due`]: under what handing it over costs (`cost_wei`) and not `needed` to cover what the
/// vault owes. So a gift of one wei after the hand-over never holds the key alive, and no reserve is left behind.
/// ⭐ AND THE VAULT IS WHOLE WITHOUT IT (A-F334 ETH, Codex REVIEW 54ef0dfd2a336929): `needed` must read `false`, a zero contract
/// too. A node that reads its vault short does not know where the shortfall waits: under this key, at a deposit address of this
/// key it never booked (it joined after that mint), so it calls no replaced key empty (the Monero rule: a custodian whose wallet is
/// short of the reserve signs nothing for a replaced key). `None` (a source that did not answer) reads not empty.
/// SAFE-FALLBACK: a short or unread vault keeps the key alive (its coins stay reachable by its own set); the retire only waits.
#[must_use]
pub fn contract_empty(waiting: bool, busy: bool, free_wei: Option<u128>, cost_wei: Option<u128>, needed: Option<bool>) -> bool {
    !waiting && !busy && needed == Some(false) && free_wei.is_some_and(|f| f == 0 || cost_wei.is_some_and(|c| !handover_due(f, c, false)))
}

/// ⭐ A-F334 — whether a replaced contract's free ether is handed over: any of it the vault needs (it is short without that
/// contract), or any amount at least what the hand-over costs. Below both it is dust: [`contract_empty`] lets the key retire.
#[must_use]
pub fn handover_due(free_wei: u128, cost_wei: u128, needed: bool) -> bool {
    free_wei > 0 && (needed || free_wei >= cost_wei)
}

/// ⭐ A-F334 (ETH) — the live key rows of this node's vault, the current row first, one per contract.
/// O1-INFINITY-REVIEWED: the vault's live rows only (at most `peg::VAULT_KEYS_ALIVE_MAX`; a replaced row retires once handed over)
fn rows(node: &Node) -> Vec<Row> {
    let vault = node.vault_here();
    let cur = node.peg().vault_key_current(vault).map(|r| r.since_tick);
    let mut out: Vec<Row> = Vec::new();
    for r in node.peg().vault_keys(vault) {
        let Some((set, addr)) = eth_vault::key_vault(vault, &r.btc.members) else { continue };
        let current = cur == Some(r.since_tick);
        if let Some(x) = out.iter_mut().find(|x| x.addr == addr) {
            x.current |= current;
        } else {
            out.push(Row { set, addr, current });
        }
    }
    out.sort_by_key(|r| !r.current);
    out
}

/// The independent harness checks the payout emitter against the same
/// live contracts that this custodian follows, including a rotating row.
#[cfg(all(test, feature = "pins-harness"))]
pub fn holds_payout_contract(node: &Node, contract: &Address) -> bool {
    rows(node).iter().any(|r| &r.addr == contract)
}

/// ⭐ R7, COINS FIRST (A-F358) — WHERE THIS NODE'S VAULT'S ETHER GOES: the contract of the current row of the vault that holds its
/// coins (`Node::vault_coins_to`) — its own current row's, or while its merge is due the RECEIVING vault's, so every live row of a
/// merging vault (its current row too) hands its ether to the vault its ledgers go to, before they do. `None` when that vault has no
/// current row whose contract derives.
fn dest(node: &Node) -> Option<Address> {
    let to = node.vault_coins_to(node.vault_here());
    let row = node.peg().vault_key_current(to)?;
    eth_vault::key_vault(to, &row.btc.members).map(|(_, a)| a)
}

/// The live rows of this node's vault that GIVE their ether: every row whose contract is not [`dest`] — each replaced row, and while
/// the vault's merge is due its current row too. What the hand-over tick proposes for and what a hand-over in flight may move.
fn giving<'a>(node: &Node, rows: &'a [Row]) -> impl Iterator<Item = &'a Row> {
    let to = dest(node);
    rows.iter().filter(move |r| Some(r.addr) != to)
}

/// ⭐ A-F359 — THE ONE LEG ID OF A REBALANCE'S ETHER MOVE out of vault `from` (the twin of `btc_payout::PayoutLane::rebalance_leg_id`):
/// derived from the slot's own coin seed, so a round names the part it moves (it is no burn), and this custodian's lock under it
/// records that it signed that move ([`EthPayoutLane::rebalance_signed`]).
/// CHAIN-OBJECT: the slot the carve put on the chain (`PegLedger::vault_part`, its digest through `Node::rebalance_coin_seed`).
#[must_use]
pub fn rebalance_leg_id(node: &Node, from: u32) -> Option<[u8; 32]> {
    let seed = node.rebalance_coin_seed(from, "ETH")?;
    let mut h = blake3::Hasher::new_derive_key("musdm.eth.rebalance-leg.v1");
    h.update(&seed);
    Some(*h.finalize().as_bytes())
}

/// ⭐ A-F359 — THE PAYOUT OF VAULT `from`'S ETHER PART to the contract of the receiving vault's key `key`: exactly the part's reserve
/// (the opening this custodian holds of the slot's Ether leg, `Node::rebalance_part_held`) under the leg's payout id, derived by both
/// vaults from the chain and their own openings alone. `None` without a slot, an opening of the part, a contract for `key`, or with
/// an empty part.
/// CHAIN-OBJECT: the carve's slot and the receiving vault's key record; Ethereum moves the ether only on the giving contract's
/// signed `pay`, whose `paid` set and log every custodian reads on its own source.
fn rebalance_payout(node: &Node, from: u32, key: &crate::peg::VaultKeyRow) -> Option<Payout> {
    let into = node.peg().vault_part(from)?.into;
    let to = eth_vault::key_vault(into, &key.btc.members).map(|(_, a)| a)?;
    Some(Payout { id: payout_id(&rebalance_leg_id(node, from)?), to, wei: part_wei(node, from)? })
}

/// ⭐ A-F359 — vault `from`'s Ether part in wei: the opening this custodian holds of the slot's Ether leg (the giver's carve, the
/// receiver's hand-off: the same commitment); `None` without one, or for an empty part.
/// CHAIN-OBJECT: the carve's slot, its Ether leg's commitment opened by this custodian's own record of it.
fn part_wei(node: &Node, from: u32) -> Option<u128> {
    let part = node.rebalance_part_held(from, crate::peg::ETH_PEG_ASSET_ID)?;
    Some(eth_vault::wei_of_atoms(u64::try_from(part.0).ok()?)).filter(|w| *w > 0)
}

/// ⭐ A-F359 — whether `logs` (payments SENT under one part's payout id) hold the part: at least `wei`, final at block `n`, paid TO one
/// of `own` (the live rows of the receiving vault: whichever key it consented to, its replaced rows hand their ether to its current
/// one) BY a contract that is none of them (a vault paying itself moves nothing in) and runs the vault's code at that block (a
/// contract that only emits the event moved nothing). `None` when a code reading does not answer: the page is asked again.
/// CACHE-ONLY: this custodian's own reading of Ethereum; it decides only whether THIS custodian signs the take.
fn part_paid(rpc: &EthRpc, logs: &[crate::eth_rpc::PayoutLog], wei: u128, own: &BTreeSet<Address>, n: u64) -> Option<bool> {
    for l in logs.iter().filter(|l| l.block <= n && l.wei >= wei && own.contains(&l.to) && !own.contains(&l.contract)) {
        if rpc.code_hash_at(&l.contract, l.block).ok()? == eth_vault::VAULT_RUNTIME_CODE_HASH {
            return Some(true);
        }
    }
    Some(false)
}

/// This custodian's Ethereum key and account (its registered custody point plus the public tweak).
fn own_account() -> Option<([u8; 32], Address)> {
    let d = crate::bridge::node_own_bridge_secret()?;
    let k = eth_vault::custodian_signing_key(&d)?;
    Some((k, eth_vault::address_of_secret(&k)?))
}

/// The vault this custodian pays from, as its chain derives it: (vault number, signer set, contract address).
fn vault_of(node: &Node) -> Option<(u32, SignerSet, Address)> {
    let vault = node.vault_here();
    let row = node.peg().vault_key_current(vault)?;
    let (set, addr) = eth_vault::key_vault(vault, &row.btc.members)?;
    Some((vault, set, addr))
}

/// This custodian's Ethereum key and its place in the set.
fn own_key(set: &SignerSet) -> Option<([u8; 32], u32)> {
    let (k, me) = own_account()?;
    let index = set.signers.iter().position(|a| *a == me)?;
    Some((k, u32::try_from(index).ok()?))
}

impl EthPayoutLane {
    #[must_use]
    pub fn new() -> Self {
        let book_path = book_path();
        // through the custody keystore, sealed at rest under the operator passphrase when one is configured (the twins' rule)
        let book = match crate::keystore::read_key_file(&book_path) {
            Ok(bytes) => crate::chain_object::decode_exact::<EthBook>(&bytes).unwrap_or_else(|| {
                eprintln!("[eth-payout] ⛔ the ether book on disk does not decode — starting from an empty book; obligations re-appear as this node re-applies its blocks");
                EthBook::default()
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => EthBook::default(),
            Err(e) => {
                eprintln!("[eth-payout] ⛔ the ether book on disk does not open ({e}) — starting from an empty book");
                EthBook::default()
            }
        };
        let floor = crate::node_files::SettleFloor::open(&book_path);
        let tags = crate::node_files::BurnTags::open(&book_path);
        let swept = crate::node_files::SweptDeposits::open(&book_path);
        EthPayoutLane {
            #[cfg(all(test, feature = "pins-harness"))]
            final_sale: None,
            book,
            book_path,
            slots: BTreeMap::new(),
            last_poll_ms: 0,
            deploy_sent_ms: BTreeMap::new(),
            floor,
            handovers: BTreeMap::new(),
            locate_from: None,
            tags,
            swept,
            seen: None,
            rebalance_seen: BTreeSet::new(),
            rebalance_cursor: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn book(&self) -> &EthBook {
        &self.book
    }

    fn save(&mut self) {
        // A-F319: the floor first; a book that dropped an obligation is never written without the floor that covers it
        if !self.floor.write_before_book(&self.book_path) {
            eprintln!("[eth-payout] ⛔ the ether settlement floor was not written: the book stays as it was on disk");
            return;
        }
        // A-F340: the tags next (a leg written without its tag is only counted owed, never dormant)
        let obligations = &self.book.obligations;
        if !self.tags.write_before_book(&self.book_path, |k| obligations.contains_key(k)) {
            eprintln!("[eth-payout] ⛔ the ether burn tags were not written: a leg booked now stays counted owed");
        }
        match postcard::to_allocvec(&self.book) {
            Ok(bytes) => {
                if let Err(e) = self.floor.write_book(&self.book_path, &bytes) {
                    eprintln!("[eth-payout] ⛔ the ether book was not written: {e}");
                }
            }
            Err(e) => eprintln!("[eth-payout] ⛔ the ether book did not encode: {e}"),
        }
    }

    /// ⭐ A-F342 — OWED, the hand-over: the burns a payout round names (empty for bytes that are not one round), which the runtime
    /// checks this custodian's legs against before the round is judged (`btc_payout::PayoutLane::note_leg_wanted`), as it does a
    /// Monero round's.
    #[must_use]
    pub fn legs_named(bytes: &[u8]) -> Vec<[u8; 32]> {
        Round::decode(bytes).map(|r| r.legs).unwrap_or_default()
    }

    /// ⭐ A-F342 — OWED, the hand-over: does this lane's book hold the obligation of the burn `nf`?
    #[must_use]
    pub fn holds_leg(&self, nf: &[u8; 32]) -> bool {
        self.book.obligations.contains_key(nf)
    }

    /// A burn the chain owes in ether, opened by this custodian from the block that carried it (handed across by the
    /// Bitcoin lane, which opens every leg: `btc_payout::PayoutLane::take_foreign_obligations`). `tag` is the set nullifier of the
    /// burn it pays (A-F340, `node_files::BurnTags`).
    #[allow(clippy::too_many_arguments)]
    pub fn book_obligation(&mut self, node: &Node, nf: [u8; 32], release_atoms: u64, redeem_to: String, burn_height: u64, pay_after: u64, tag: [u8; 32]) {
        // CACHE-ONLY: owed by the chain and not paid by this custodian (`Node::payout_owed_here`): a block window read again after a
        // restart never books a burn whose payout this custodian watched confirm (A-F375)
        if release_atoms == 0 || !node.payout_owed_here(&nf) || eth_vault::parse_address(&redeem_to).is_none() {
            return;
        }
        self.book.obligations.entry(nf).or_insert(EthObligation { release_atoms, redeem_to, burn_height, pay_after });
        self.tags.note(nf, tag);
        self.save();
        // DB-375: the burn's nullifier is not logged (beside the amount it would link a USDm spend to a payout)
        eprintln!("[eth-payout] obligation booked ({release_atoms} gwei, height {burn_height})");
    }

    /// ⭐ B3-SWEEP — A MINTED DEPOSIT TO SWEEP, handed across by the Bitcoin lane (`take_foreign_coins`) from the mint the block
    /// applied: booked only when its tag (from the sealed leg's nonce, `eth_vault::deposit_tag`) re-derives its one-time address
    /// under one of this vault's key rows (the DB-123 rule: only an address the custody set controls is the reserve's).
    pub fn note_deposit(&mut self, node: &Node, address: &str, d_blind: &crate::spend_frontier::Digest4) {
        let Some(at) = eth_vault::parse_address(address.trim()) else { return };
        let tag = eth_vault::deposit_tag(&crate::spend_frontier::digest_to_lane_bytes(d_blind));
        let vault = node.vault_here();
        let found = node.peg().vault_keys(vault).iter().find_map(|k| {
            let (_, v) = eth_vault::key_vault(vault, &k.btc.members)?;
            (eth_vault::deposit_address(&v, &tag) == at).then_some(v)
        });
        if let Some(v) = found {
            self.book.deposits.insert(tag, (v, at));
            self.save();
        }
    }

    /// ⭐ B3-SWEEP — each poll, on every node: the booked deposits whose address is empty at the finalized block with its forwarder
    /// standing (swept for good: the forwarder refuses any later transfer) leave the book; then, on this node's turn, the rest are
    /// swept. The current row's proposer sweeps every deposit it booked; ⭐ A-F334 (ETH): on a replaced row's turn, that row's member
    /// (one that left the vault included) sweeps the deposits it booked to that row's contract, so a deposit only the replaced row's
    /// members booked is swept and handed over, never left at its address. Before, only the current row's proposer swept, and only
    /// it ever dropped a swept deposit: a departed member's book kept them, and its view of the replaced key never read empty.
    fn sweep_tick(&mut self, node: &Node, rpc: &EthRpc) {
        self.prune_swept(rpc);
        let all = Self::am_proposer(node);
        let turns: BTreeSet<Address> = rows(node).iter().filter(|r| !r.current && Self::turn(node, r)).map(|r| r.addr).collect();
        if !self.book.deposits.is_empty() && (all || !turns.is_empty()) {
            self.sweep_waiting(rpc, |vault| all || turns.contains(vault));
        }
    }

    /// A booked deposit whose address is empty at the finalized block with its forwarder standing (swept for good) leaves the book.
    /// ⭐ A-F351: its id (the replay id of the EIP-55 text, the one spelling a mint takes, `Node::eth_reserve_address_is_vaults_own`)
    /// is kept beside the book first ([`crate::node_files::SweptDeposits`]), so the lane names it in its release until the chain
    /// applies it; a deposit whose id could not be written stays booked for the next poll.
    fn prune_swept(&mut self, rpc: &EthRpc) {
        let mut done = Vec::new();
        for (tag, (_, at)) in &self.book.deposits {
            let (Ok(bal), Ok(code)) = (rpc.balance_finalized(at), rpc.code_hash_finalized(at)) else { continue };
            if bal == 0 && code != eth_vault::keccak(&[]) {
                done.push((*tag, crate::peg::deposit_id_for_reserve_address(&eth_vault::address_text(at))));
            }
        }
        let mut dropped = false;
        for (tag, d) in &done {
            if self.swept.note(&self.book_path, *d) {
                dropped |= self.book.deposits.remove(tag).is_some();
            }
        }
        if dropped {
            self.save();
        }
    }

    /// ⭐ A-F351 — each poll, the swept deposits whose release the chain still owes are named in this custodian's own release
    /// again (`Node::queue_deposit_swept`); one the chain holds nothing of leaves the file.
    fn release_swept(&mut self, node: &mut Node, coin_ledger: u32) {
        let ledger = node.ledger_here(coin_ledger);
        let path = self.book_path.clone();
        self.swept.retain_owed(&path, |d| node.queue_deposit_swept(ledger, d));
    }

    /// ONE permissionless `sweep` per vault `due` names, of the booked deposits still waiting at their one-time addresses (at most
    /// `eth_vault::SWEEP_TAGS_MAX`), sent from this custodian's own account: it can only move ether into the vault, so it needs no
    /// signatures.
    fn sweep_waiting(&mut self, rpc: &EthRpc, due: impl Fn(&Address) -> bool) {
        let mut by_vault: BTreeMap<Address, Vec<[u8; 32]>> = BTreeMap::new();
        for (tag, (vault, at)) in &self.book.deposits {
            if due(vault) && rpc.balance_finalized(at).is_ok_and(|b| b > 0) {
                let v = by_vault.entry(*vault).or_default();
                if v.len() < eth_vault::SWEEP_TAGS_MAX {
                    v.push(*tag);
                }
            }
        }
        let Some(d) = crate::bridge::node_own_bridge_secret() else { return };
        let Some(key) = eth_vault::custodian_signing_key(&d) else { return };
        let Some(me) = eth_vault::address_of_secret(&key) else { return };
        for (vault, tags) in by_vault {
            let Some(data) = eth_vault::sweep_calldata(&tags) else { continue };
            let (Ok(chain_id), Ok((base, tip)), Ok(nonce)) = (rpc.chain_id(), rpc.fees(), rpc.nonce_pending(&me)) else { return };
            let tx = crate::eth_tx::Tx1559 {
                chain_id,
                nonce,
                max_priority_fee_per_gas: tip,
                max_fee_per_gas: base.saturating_mul(2).saturating_add(tip),
                // about 45,000 gas a deposit (a CREATE2 and the hand-over, eth_vault::SWEEP_TAGS_MAX's note) plus the call
                gas_limit: 60_000 + 50_000 * tags.len() as u64,
                to: Some(vault),
                value: 0,
                data,
            };
            if !Self::gas_ready(rpc, &me, tx.gas_limit, tx.max_fee_per_gas, "the sweep of minted deposits") {
                continue;
            }
            let Some(raw) = tx.sign(&key) else { continue };
            match rpc.send_raw(&raw) {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a count, never an address, tag or amount
                Ok(_) => eprintln!("[eth-payout] swept {} minted deposit(s) into the vault", tags.len()),
                Err(e) => eprintln!("[eth-payout] the Ethereum node did not take the sweep: {e}"),
            }
        }
    }

    /// ⭐ FAILURES SPEAK PLAINLY (the UX pillar): a send this custodian pays the gas of (a deployment, a sweep, a payout) goes only when
    /// its own Ethereum account covers `gas_limit × max_fee` at the newest block; otherwise the node says which account to fund and with
    /// how much, once a proposer slot, and the send is tried again at its next slot. Before this, an unfunded custodian never deployed,
    /// swept or paid, and said nothing.
    /// DIGITAL-CASH-PRIVACY-REVIEWED: the custodian's own gas account, public on Ethereum and derived from its registered custody point;
    /// nothing of any user.
    fn gas_ready(rpc: &EthRpc, me: &eth_vault::Address, gas_limit: u64, max_fee: u128, what: &str) -> bool {
        let need = u128::from(gas_limit).saturating_mul(max_fee);
        match rpc.balance_latest(me) {
            Ok(have) if have >= need => true,
            Ok(have) => {
                eprintln!("[eth-payout] ⛔ {what} waits for gas: this custodian's Ethereum account {} holds {have} wei and the send needs up to {need} wei; fund that account", crate::eth_rpc::hex0x(me));
                false
            }
            Err(e) => {
                eprintln!("[eth-payout] {what} waits: this node's Ethereum source did not answer the gas account's balance ({e})");
                false
            }
        }
    }

    /// ⭐ B3-DEPLOY — THE CURRENT KEY ROW'S VAULT, DEPLOYED: when the row's CREATE2 address (`eth_vault::key_vault`, E2) holds no code
    /// at the finalized block, the slot's proposer sends its deployment through the deterministic proxy from its own account. The
    /// proxy's code is read from this node's own source and compared with `CREATE2_PROXY_CODE_HASH` first: a chain where that
    /// address holds other code gets no deployment from us. The bytes are fixed by the address (code and signer set), so anyone's
    /// deployment, and any second one, lands exactly this contract or fails; one try a proposer slot.
    fn deploy_if_missing(&mut self, node: &Node, rpc: &EthRpc, now_ms: u64) {
        let Some((vault, set, addr)) = vault_of(node) else { return };
        if self.deploy_sent_ms.get(&addr).is_some_and(|t| now_ms.saturating_sub(*t) < crate::btc_payout::PROPOSER_SLOT_MS) {
            return;
        }
        match rpc.code_hash_finalized(&addr) {
            Ok(h) if h == eth_vault::keccak(&[]) => {}
            _ => return, // deployed already (or unreadable now: tried again next slot)
        }
        if rpc.code_hash_finalized(&eth_vault::CREATE2_PROXY).ok() != Some(eth_vault::CREATE2_PROXY_CODE_HASH) {
            eprintln!("[eth-payout] ⛔ not deploying: the deterministic-deployment proxy's code on this node's Ethereum source is not the one this release names");
            return;
        }
        let (Some(data), Some(d)) = (eth_vault::vault_deploy_calldata(vault, &set), crate::bridge::node_own_bridge_secret()) else { return };
        let Some(key) = eth_vault::custodian_signing_key(&d) else { return };
        let Some(me) = eth_vault::address_of_secret(&key) else { return };
        let (Ok(chain_id), Ok((base, tip)), Ok(nonce)) = (rpc.chain_id(), rpc.fees(), rpc.nonce_pending(&me)) else { return };
        let gas = match rpc.estimate_gas(&me, Some(&eth_vault::CREATE2_PROXY), &data, 0) {
            Ok(g) => g,
            Err(e) => {
                eprintln!("[eth-payout] the vault's deployment was not estimated by this node's Ethereum source ({e}); tried again next slot");
                self.deploy_sent_ms.insert(addr, now_ms);
                return;
            }
        };
        if !Self::gas_ready(rpc, &me, gas.saturating_add(gas / 5), base.saturating_mul(2).saturating_add(tip), "the vault's deployment") {
            self.deploy_sent_ms.insert(addr, now_ms);
            return;
        }
        let tx = crate::eth_tx::Tx1559 {
            chain_id,
            nonce,
            max_priority_fee_per_gas: tip,
            max_fee_per_gas: base.saturating_mul(2).saturating_add(tip),
            gas_limit: gas.saturating_add(gas / 5),
            to: Some(eth_vault::CREATE2_PROXY),
            value: 0,
            data,
        };
        let Some(raw) = tx.sign(&key) else { return };
        self.deploy_sent_ms.insert(addr, now_ms);
        match rpc.send_raw(&raw) {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a vault index — public chain structure
            Ok(_) => eprintln!("[eth-payout] sent the deployment of vault {vault}'s contract for its current key"),
            Err(e) => eprintln!("[eth-payout] the Ethereum node did not take the vault's deployment: {e}"),
        }
    }

    /// F1: owed, from a final block, past its pay-after. ⭐ A-F375: owed by THIS custodian ([`Node::payout_owed_here`]): a burn
    /// whose release it queued is paid, until the chain folds it, through a restart too. The proposer and every co-signer read it.
    /// CACHE-ONLY: the chain's owed book less this custodian's own kept releases; it decides only this lane's proposal and signature.
    fn payable(&self, node: &Node, nf: &[u8; 32]) -> bool {
        self.book.obligations.get(nf).is_some_and(|ob| {
            node.payout_owed_here(nf) && ob.burn_height <= node.payout_final_height() && ob.pay_after <= node.payout_final_time_ms()
        })
    }

    fn am_proposer(node: &Node) -> bool {
        let Some(me) = node.custodian_id() else { return false };
        let ids = node.custody_set_here();
        if ids.is_empty() {
            return false;
        }
        let slot = (node.payout_final_time_ms() / crate::btc_payout::PROPOSER_SLOT_MS) as usize % ids.len();
        ids[slot] == me
    }

    /// ⭐ A-F336 (ETH) — whether it is this node's turn to propose for `row` and to send first: the current row's turn is the vault's
    /// rotation ([`Self::am_proposer`]); a replaced row's rotates over ITS OWN signers, so a member that left the vault still takes its
    /// turns for the row it signs for.
    fn turn(node: &Node, row: &Row) -> bool {
        if row.current {
            return Self::am_proposer(node);
        }
        let Some((_, me)) = own_account() else { return false };
        let n = row.set.signers.len();
        // CACHE-ONLY: the finalized chain time this node holds; it decides only whose turn it is to propose or send first
        let t = node.payout_final_time_ms();
        n > 0 && row.set.signers[(t / crate::btc_payout::PROPOSER_SLOT_MS) as usize % n] == me
    }

    /// F4: whether burn `nf` is locked to another round than `key` (a lock an older build made under the bare round id still counts
    /// for that round on the current row).
    fn locked_elsewhere(&self, nf: &[u8; 32], key: &[u8; 32], r: &Round, row: &Row) -> bool {
        self.book.locks.get(nf).is_some_and(|l| l != key && !(row.current && *l == r.id()))
    }

    /// ⭐ A-F359 — THIS VAULT'S ETHER PART MOVE, when round `r` is it: one leg, the part's id ([`rebalance_leg_id`]), no refund (the
    /// part arrives whole; its sender pays its own gas, as a hand-over's does), paying exactly the part to the receiving vault's current
    /// consented key's contract ([`rebalance_payout`] under `Node::rebalance_send_key`). `None` for every other round.
    /// CHAIN-OBJECT: the carve's slot and the consent two thirds of the receiving vault signed over it (`Node::rebalance_send_key`).
    fn part_move(node: &Node, r: &Round) -> Option<Payout> {
        let here = node.vault_here();
        match r.legs[..] {
            [leg] if r.refund_cap_wei == 0 && Some(leg) == rebalance_leg_id(node, here) => rebalance_payout(node, here, &node.rebalance_send_key(here)?),
            _ => None,
        }
    }

    /// ⭐ A-F364 — IS `row` THE CONTRACT OF THE KEY VAULT `from`'s PART WAS CARVED UNDER (`PegLedger::vault_part_row`)? The one row a
    /// part move is judged on, so the one row it is signed, sent and paid on. The cancel counts two thirds of that key holding no lock.
    /// A move two thirds of any other row signed (a replaced row still handing over, A-F334) need share no custodian with them: both
    /// would pass, the ether would leave and the cancel would give the giving vault's ledger the part back. A move signed on the carve
    /// row before a re-key is still that row's, and is sent and paid after it.
    /// CHAIN-OBJECT: the carve's slot and the giving vault's key records.
    fn on_carve_row(node: &Node, from: u32, row: &Row) -> bool {
        node.peg().vault_part_row(from).and_then(|k| eth_vault::key_vault(from, &k.btc.members)).is_some_and(|(_, a)| a == row.addr)
    }

    /// What round `r` pays: this vault's part move ([`Self::part_move`]), else its burns by this node's book (`payouts_of`).
    /// CHAIN-OBJECT: the carve's slot for a part, the burns the chain applied for the book's legs; the contract pays only a signed set.
    fn payouts(&self, node: &Node, r: &Round) -> Option<Vec<Payout>> {
        match Self::part_move(node, r) {
            Some(p) => Some(vec![p]),
            None => payouts_of(&self.book, &r.legs, r.refund_cap_wei),
        }
    }

    /// What a round pays out of its contract, refund cap included, by this node's book (`None` once a leg left the book).
    fn round_total(&self, node: &Node, r: &Round) -> Option<u128> {
        self.payouts(node, r)?.iter().map(|p| p.wei).sum::<u128>().checked_add(r.refund_cap_wei)
    }

    /// ⭐ A-F336 (ETH) — the live row a round is signed on: the one whose contract's digest every signature it carries verifies under
    /// (a round always carries its proposer's). `None` for a round with no signature, or none this book can rebuild.
    fn row_of(&self, r: &Round, node: &Node, rows: &[Row]) -> Option<Row> {
        if r.sigs.is_empty() {
            return None;
        }
        let payouts = self.payouts(node, r)?;
        let sigs = r.contract_sigs();
        rows.iter()
            .find(|row| {
                let d = eth_vault::pay_digest(r.chain_id, &row.addr, r.epoch, &payouts, &[], r.refund_cap_wei);
                eth_vault::signed_weight(&d, &row.set, &sigs).is_some()
            })
            .cloned()
    }

    /// ⭐ JUDGE A ROUND ON THIS NODE'S OWN BOOK, CHAIN AND SOURCE, on the live row `row` (one of `rows`): the payouts and the
    /// digest it would sign, or `None`.
    fn judge(&self, r: &Round, node: &Node, rpc: &EthRpc, rows: &[Row], row: &Row) -> Option<(Vec<Payout>, [u8; 32])> {
        if r.vault != node.vault_here() {
            return None;
        }
        if rpc.chain_id().ok()? != r.chain_id {
            eprintln!("[eth-payout] ⛔ not signing: the round names another Ethereum chain than this node's source follows");
            return None;
        }
        // F2: the vault's code and signer set, read at the finalized block from this node's own source
        if rpc.code_hash_finalized(&row.addr).ok()? != eth_vault::VAULT_RUNTIME_CODE_HASH {
            eprintln!("[eth-payout] ⛔ not signing: the code at this key's vault address is not this release's vault");
            return None;
        }
        let state = rpc.vault_state(&row.addr).ok()?;
        if state.epoch != r.epoch || state.signer_set_hash != row.set.hash(state.epoch) {
            eprintln!("[eth-payout] ⛔ not signing: the vault's signer set is not the one this node's chain derives");
            return None;
        }
        // F1 and F4, leg by leg; a burn any live row's contract paid is never signed again (A-F336: one burn, one contract)
        // ⭐ A-F359: a part move is owed by the carve's slot, not the book, and (A-F364) is one only on the carve key's row; a round signed
        // before a re-key is paid by its own row like any other (A-F336), and its lock keeps every custodian to that one row
        let part = Self::part_move(node, r).is_some() && Self::on_carve_row(node, node.vault_here(), row);
        let key = r.key_on(&row.addr);
        for nf in &r.legs {
            if !(part || self.payable(node, nf)) || self.locked_elsewhere(nf, &key, r, row) {
                return None;
            }
            for x in rows {
                if rpc.paid_finalized(&x.addr, &payout_id(nf)).ok()? {
                    return None;
                }
            }
        }
        // F7
        let (base, tip) = rpc.fees().ok()?;
        if r.refund_cap_wei > refund_ceiling_wei(base, tip, r.legs.len(), row.set.signers.len()) {
            eprintln!("[eth-payout] ⛔ not signing: the refund cap is above {}× this node's own fee reading (F7)", crate::btc_payout::FEE_CEIL_MULTIPLE);
            return None;
        }
        // CHAIN-OBJECT: the burns the chain applied (the book) or the carve's slot (a part); the contract pays only what this signs
        let payouts = self.payouts(node, r)?;
        let total: u128 = payouts.iter().map(|p| p.wei).sum::<u128>().checked_add(r.refund_cap_wei)?;
        if state.balance_wei.saturating_sub(state.owed_total_wei) < total {
            return None; // the vault cannot pay it yet (a deposit still at its one-time address is swept first)
        }
        let digest = eth_vault::pay_digest(r.chain_id, &row.addr, r.epoch, &payouts, &[], r.refund_cap_wei);
        Some((payouts, digest))
    }

    /// Add this custodian's signature when it agrees and has not signed, with its key in `row`'s set (A-F336: a member of a replaced
    /// row signs that row's rounds): `true` when the round changed.
    /// ⭐ R7, COINS FIRST (A-F358): never while its vault's merge is due (`Node::own_vault_coins_leaving`, the one predicate every
    /// payout lane reads): its ether is leaving for the receiving vault, which pays those burns once the ledgers follow. A round that
    /// already passes is still sent and paid (`send_if_passing` judges, it does not sign), and the hand-over waits for it.
    /// ⭐ A-F360: a part move takes a fresh signature only inside its half of the cancel's wait (`Node::rebalance_move_open`); one
    /// signed in time is still sent and paid after it (`send_if_passing` judges, it does not sign).
    fn co_sign(&mut self, r: &mut Round, node: &Node, rpc: &EthRpc, rows: &[Row], row: &Row) -> bool {
        if node.own_vault_coins_leaving() || (!node.rebalance_move_open(node.vault_here()) && Self::part_move(node, r).is_some()) {
            return false;
        }
        let Some((_payouts, digest)) = self.judge(r, node, rpc, rows, row) else { return false };
        let Some((key, index)) = own_key(&row.set) else { return false };
        if r.sigs.iter().any(|s| s.index == index) {
            return false;
        }
        let Some((v, rr, ss)) = eth_vault::sign(&key, &digest) else { return false };
        let lock = r.key_on(&row.addr);
        for nf in &r.legs {
            self.book.locks.insert(*nf, lock);
        }
        self.save();
        r.sigs.push(RoundSig { index, v, r: rr, s: ss });
        r.sigs.sort_by_key(|s| s.index);
        true
    }

    fn wire(r: &Round) -> Option<WireMsg> {
        r.encode().map(WireMsg::EthPayout)
    }

    /// A round from the mesh: judged on this node's own book, chain and source, its signatures checked, co-signed, the
    /// union of the signatures kept; `(relay it, messages to send)`.
    pub fn on_round(&mut self, bytes: &[u8], node: &Node) -> (bool, Vec<WireMsg>) {
        let Some(mut r) = Round::decode(bytes) else { return (false, Vec::new()) };
        let Some(rpc) = EthRpc::from_env() else { return (false, Vec::new()) };
        let rows = rows(node);
        // every signature it carries must be a good one for its row's digest (a junk signature is never relayed)
        let Some(row) = self.row_of(&r, node, &rows) else { return (false, Vec::new()) };
        if self.judge(&r, node, &rpc, &rows, &row).is_none() {
            return (false, Vec::new());
        }
        let id = r.key_on(&row.addr);
        // ⭐ A-F336 (ETH): a round this node holds locks every leg it carries (F4) whether or not this node can sign it, so a node
        // outside the replaced row (a newcomer) never signs a leg the replaced row's round still carries into the current row's
        // ⭐ A-F360: a part round of the CURRENT row seen past the move's half of the cancel's wait is held by none: nobody signs it
        // fresh then (`co_sign`), so the hold would only keep a custodian that never signed it from the part's cancel
        let holds = row.current && Self::part_move(node, &r).is_some() && !node.rebalance_move_open(node.vault_here());
        let fresh: Vec<[u8; 32]> = r.legs.iter().filter(|nf| !holds && !self.book.locks.contains_key(*nf)).copied().collect();
        for nf in &fresh {
            self.book.locks.insert(*nf, id);
        }
        if !fresh.is_empty() {
            self.save();
        }
        let held = self.slots.get(&id).map_or(0, |s| s.round.sigs.len());
        self.co_sign(&mut r, node, &rpc, &rows, &row);
        let part = Self::part_move(node, &r).is_some();
        let slot = self.slots.entry(id).or_insert(Slot { round: r.clone(), row: row.addr, passing_since_ms: None, sent: None, part });
        let mut all: BTreeMap<u32, RoundSig> = slot.round.sigs.iter().map(|s| (s.index, *s)).collect();
        for s in &r.sigs {
            all.entry(s.index).or_insert(*s);
        }
        slot.round.sigs = all.into_values().collect();
        let grew = slot.round.sigs.len() > held;
        let out = if grew { Self::wire(&slot.round).into_iter().collect() } else { Vec::new() };
        (grew, out)
    }

    /// The poll: settle what Ethereum made final, propose on this node's turn, send what passes. Inert until the coin
    /// table holds an ether row and this node names an Ethereum source.
    pub fn tick(&mut self, node: &mut Node, now_ms: u64) -> Vec<WireMsg> {
        let mut out = Vec::new();
        if now_ms.saturating_sub(self.last_poll_ms) < ETH_PAYOUT_POLL_MS || crate::bridge_assets::by_ticker("ETH").is_none() {
            return out;
        }
        self.last_poll_ms = now_ms;
        let Some(rpc) = EthRpc::from_env() else {
            // A-F319 — CACHE-ONLY: no Ethereum source, nothing observed: new Ether issuance HELD on this node
            node.set_coin_reserve_solvency_hold(crate::peg::COIN_ETH_ASSET_ID, true);
            // A-F334 — CACHE-ONLY: nor any replaced contract read: no key may retire on this custodian's word
            node.set_replaced_coin_view(crate::peg::COIN_ETH_ASSET_ID, BTreeMap::new());
            return out;
        };
        // ⭐ A-F334 — CACHE-ONLY: each replaced key's contract read empty or not by this node's own source; only an empty one lets
        // this custodian sign that key's retire (`Node::vault_key_retire_due`)
        let replaced = self.replaced_empty(node, &rpc);
        node.set_replaced_coin_view(crate::peg::COIN_ETH_ASSET_ID, replaced);
        // A-F319 — CACHE-ONLY: settles this node's own book from its own source; a floor lost beside its book stays HELD until its
        // own source shows final a payout this node sent in this run (`SettleFloor::settled_own`)
        self.settle(node, &rpc);
        // ⭐ A-F359 — CACHE-ONLY: the Ether parts for this vault this node's own source shows paid to its consented key (the take)
        self.check_rebalance_arrivals(node, &rpc);
        // A-F319 — CACHE-ONLY: this node's own observation of its vault's ether vs the reserve; it gates only this node's
        // attestation of NEW Ether issuance (`peg::solvency_hold_of`), recomputed every poll from its own source, never a transition
        self.report_solvency(node, &rpc);
        if Self::am_proposer(node) {
            self.deploy_if_missing(node, &rpc, now_ms);
        }
        self.sweep_tick(node, &rpc);
        out.extend(self.propose_tick(node, &rpc));
        // ⭐ A-F334: each replaced key's contract handed over to the current one by that key's own members
        out.extend(self.handover_tick(node, &rpc, now_ms));
        let ids: Vec<[u8; 32]> = self.slots.keys().copied().collect();
        for id in ids {
            self.send_if_passing(&id, node, &rpc, now_ms);
            // a round in flight is re-sent each poll until it settles (a peer that missed it gets it again)
            if let Some(s) = self.slots.get(&id) {
                if s.sent.is_none() {
                    out.extend(Self::wire(&s.round));
                }
            }
        }
        out
    }

    /// ⭐ A-F319 (DB-122 F6 for Ether) — this custodian's verdict on its vault's ether, from ITS OWN source, every reading taken at
    /// ONE finalized block N (Codex REVIEW c93230550e0d4505: readings at different heights, and a broadcast counted as paid):
    ///   owed  = the reserve its openings of Ether's two ledgers commit to + the release of every booked burn no live row paid by N
    ///   seen  = each live row's contract's ether less `owedTotal` (set aside, not the vault's) + each minted deposit still at its
    ///           one-time address (A-F334: a replaced row's contract counts until it retires, so a re-key holds no issuance)
    ///   short = owed > seen (`peg::reserve_short`)
    /// EACH PAYOUT IS DEDUCTED EXACTLY ONCE: the chain takes a burn's release out of the reserve when it applies the BURN
    /// (`PegLedger` peg-out carrier, `verify_peg_out_carrier_delta`), but the vault still owes it, so it is owed until `paid` at N;
    /// from then the vault's balance (or `owedTotal`, set aside) shows it gone. A payout is never credited. Short ⇒ new Ether
    /// issuance is held on this node (`peg::solvency_hold_of`), never a redemption. UNKNOWN IS HELD: a reading that does not answer
    /// whole, or a reserve this node cannot open whole, records HELD, never leaving an older clear verdict standing.
    fn report_solvency(&mut self, node: &mut Node, rpc: &EthRpc) {
        let short = self.vault_short(node, rpc).unwrap_or(true);
        node.set_coin_reserve_solvency_hold(crate::peg::COIN_ETH_ASSET_ID, short);
    }

    /// ⭐ A-F334 — CACHE-ONLY: for each REPLACED key of this node's vault, whether this node's own source reads nothing left in that
    /// key's contract ([`contract_empty`]): a replaced key whose members derive the current contract leaves nothing behind (the
    /// same contract carries on); any other has no minted deposit booked to it still waiting (one leaves the book once its address
    /// is swept for good), nothing this node pays or settles through it ([`Self::busy`]), and holds nothing beyond what `owedTotal`
    /// sets aside for redeemers but dust: under what a hand-over costs at this node's fee reading and not needed to cover what the
    /// vault owes, read at one finalized block no lower than the settlement floor. No floor, or a source that does not answer, reads
    /// `false`.
    fn replaced_empty(&self, node: &Node, rpc: &EthRpc) -> BTreeMap<(u32, u64), bool> {
        let vault = node.vault_here();
        let rows = rows(node);
        let current = rows.iter().find(|r| r.current).map(|r| r.addr);
        let rd = self.reading(node, rpc, &rows);
        let fees = rpc.fees().ok();
        node.peg()
            .vault_keys(vault)
            .iter()
            .filter(|r| r.replaced_tick.is_some())
            .map(|r| {
                let empty = match eth_vault::key_vault(vault, &r.btc.members) {
                    Some((_, a)) if Some(a) == current => true,
                    Some((set, a)) => contract_empty(
                        self.book.deposits.values().any(|(v, _)| *v == a),
                        self.busy(node, rpc, &a, rd.as_ref().map(|(n, _)| *n)),
                        rd.as_ref().and_then(|(_, x)| x.free.get(&a).copied()),
                        fees.map(|(b, t)| refund_ceiling_wei(b, t, 1, set.signers.len())),
                        rd.as_ref().map(|(_, x)| x.short_without(Some(&a))),
                    ),
                    None => false,
                };
                ((vault, r.since_tick), empty)
            })
            .collect()
    }

    /// ⭐ A-F334 (ETH) — whether this node still pays or settles anything through contract `a`: a round it holds on it, or a burn its
    /// book owes that `a` paid by block `n` while the chain has not yet released it (this node settles that one there). Unknown is busy.
    /// O1-INFINITY-REVIEWED: the rounds in flight and the burns booked (each leaves once settled)
    fn busy(&self, node: &Node, rpc: &EthRpc, a: &Address, n: Option<u64>) -> bool {
        let Some(n) = n else { return true };
        self.slots.values().any(|s| s.row == *a)
            || self.book.obligations.keys().any(|nf| node.peg().release_pending(nf) && rpc.paid_at(a, &payout_id(nf), n) != Ok(false))
    }

    /// ⭐ A-F334 (ETH) — THE VAULT'S ETHER ACROSS ITS LIVE ROWS, by this node's own source, every reading at ONE finalized block N no
    /// lower than the settlement floor (A-F319): what it owes in atoms (the reserve its openings commit to, plus every booked burn no
    /// live row's contract shows paid by N) and what each live row's contract holds (its ether beyond `owedTotal`, and what still waits
    /// at its booked deposit addresses). `None` when any reading does not answer whole.
    /// O1-INFINITY-REVIEWED: the live rows (at most `peg::VAULT_KEYS_ALIVE_MAX`), the deposits and burns booked (each leaves once swept
    /// or settled)
    fn reading(&self, node: &Node, rpc: &EthRpc, rows: &[Row]) -> Option<(u64, Reading)> {
        let reserve = node.custodian_coin_reserve_value(crate::peg::COIN_ETH_ASSET_ID)?;
        if rows.is_empty() {
            return None;
        }
        // a finalized block below the settlement floor (a lagging source, or a source restored to an older state) decides nothing
        let floor = self.floor.reading()?;
        let n = rpc.finalized_block().ok().filter(|n| *n >= floor)?;
        let mut free = BTreeMap::new();
        for row in rows {
            free.insert(row.addr, rpc.balance_at(&row.addr, n).ok()?.saturating_sub(rpc.owed_total_at(&row.addr, n).ok()?));
        }
        let mut waiting: BTreeMap<Address, u128> = BTreeMap::new();
        for (vault, at) in self.book.deposits.values() {
            if free.contains_key(vault) {
                let held = rpc.balance_at(at, n).ok()?;
                let w = waiting.entry(*vault).or_insert(0);
                *w = w.saturating_add(held);
            }
        }
        // CACHE-ONLY: this node's own reading of what its vault still owes at block N; it decides only its own issuance hold and views
        // (a burn a live row's contract shows paid by N is owed no more: the ether left that contract; one paid by a contract no
        // longer live left the book when it was found, `settle_book`)
        let mut owed = reserve;
        for (nf, ob) in self.book.obligations.iter().filter(|(nf, _)| !self.tags.dormant(node, nf)) {
            if !Self::live_paid(rpc, rows, nf, n)? {
                owed = owed.checked_add(u128::from(ob.release_atoms))?;
            }
        }
        Some((n, Reading { owed, free, waiting }))
    }

    /// ⭐ A-F319/A-F334 — THE ONE DECIDER of "this node's own source shows burn `nf` paid at block `n` by a LIVE row": its payout id in
    /// the `paid` set of one of `rows`' contracts. `None` when a read did not answer before a payment was seen. The solvency reading
    /// and the book's settlement both ask it; a payment by any other contract is found by its id ([`Self::locate`]).
    fn live_paid(rpc: &EthRpc, rows: &[Row], nf: &[u8; 32], n: u64) -> Option<bool> {
        for r in rows {
            if rpc.paid_at(&r.addr, &payout_id(nf), n).ok()? {
                return Some(true);
            }
        }
        Some(false)
    }

    /// ⭐ A-F334 v3 (Codex REVIEW 591a30908bc35995) — ONE PAGE OF THE SEARCH FOR A RELEASED BURN'S PAYMENT BY ITS ID, in this node's own
    /// source, for a burn no live row's contract shows paid (its paying row retired, was born and retired while this node was away or
    /// down, or this node adopted a state past that row's whole life): the `Paid`/`SetAside` logs of `payout_id(nf)` in one page of
    /// [`LOG_PAGE_BLOCKS`] finalized blocks, newest first from the cursor kept in the settlement record (so pages advance across
    /// polls and restarts; past block 0 it starts again at the newest). A log counts only when the contract that emitted it carries
    /// the vault's exact runtime code at that block (`eth_vault::VAULT_RUNTIME_CODE_HASH`: no other way to move ether, so a `Paid`
    /// is ether sent and a `SetAside` is ether only the recipient can `collect`), names this burn's own recipient, and is at least
    /// what a custodian round pays for it ([`paid_enough`]): the redeemer HAS its ether, whichever set signed it, and a look-alike
    /// contract or a copied id pays nothing. NO ROW IS KNOWN OR KEPT for it. `Some(block)` is that payment's block; `None` while
    /// not found (the cursor moved) or a read did not answer (it stays where it was).
    /// O1-INFINITY-REVIEWED: one page of logs of one id; the cursor is one string a booked burn, gone when the burn leaves
    fn locate(&mut self, rpc: &EthRpc, nf: &[u8; 32], ob: &EthObligation, n: u64) -> Option<u64> {
        let to = eth_vault::parse_address(&ob.redeem_to)?;
        let hi = self.floor.cursor(nf).and_then(|c| c.parse::<u64>().ok()).map_or(n, |c| c.min(n));
        let lo = hi.saturating_sub(LOG_PAGE_BLOCKS - 1);
        let logs = rpc.payout_logs(&payout_id(nf), lo, hi).ok()?;
        for l in logs.iter().filter(|l| l.block <= n && l.to == to && paid_enough(l.wei, ob.release_atoms)) {
            if rpc.code_hash_at(&l.contract, l.block).ok()? == eth_vault::VAULT_RUNTIME_CODE_HASH {
                return Some(l.block);
            }
        }
        self.floor.set_cursor(nf, (lo > 0).then(|| (lo - 1).to_string()));
        None
    }

    /// The verdict [`Self::report_solvency`] records, every live row's contract counted; `None` when any reading does not answer whole.
    /// The same reading's sum is kept as what this custodian's own source shows of its vault's ether ([`Self::coins_seen`], A-F358).
    fn vault_short(&mut self, node: &Node, rpc: &EthRpc) -> Option<bool> {
        let rd = self.reading(node, rpc, &rows(node)).map(|(_, rd)| rd);
        self.seen = rd.as_ref().map(|r| (self.last_poll_ms, r.seen_atoms_without(None)));
        Some(rd?.short_without(None))
    }

    /// ⭐ R7, COINS FIRST (A-F358) — what this custodian's LATEST poll of its own Ethereum source showed its vault holding across its
    /// live rows, in atoms (each contract's ether beyond `owedTotal` and what waits at its booked deposit addresses, at one finalized
    /// block): what the merge lane reads before this custodian accepts ledgers into its vault. `None` when the latest poll did not
    /// read it whole (no source, or a reading that did not answer): an older figure is never offered.
    /// CACHE-ONLY: this node's own view of Ethereum; it decides only what THIS custodian signs.
    #[must_use]
    pub fn coins_seen(&self) -> Option<u128> {
        self.seen.filter(|(at, _)| *at == self.last_poll_ms).map(|(_, s)| s)
    }

    /// This node's turn: one round of the payable burns not already in flight, signed by this node first, on the CURRENT row's
    /// contract (A-F336: a replaced row only finishes the rounds signed on it and hands its ether over); the round and its contract.
    fn propose(&mut self, node: &Node, rpc: &EthRpc) -> Option<(Round, Address)> {
        if node.own_vault_coins_leaving() {
            return None; // R7 (A-F358): no cash-out from ether that is leaving for the receiving vault
        }
        let rows = rows(node);
        let row = rows.iter().find(|r| r.current)?.clone();
        let vault = node.vault_here();
        let in_flight: BTreeSet<[u8; 32]> = self.slots.values().flat_map(|s| s.round.legs.iter().copied()).collect();
        let legs: Vec<[u8; 32]> = self
            .book
            .obligations
            .keys()
            .filter(|nf| !in_flight.contains(*nf) && !self.book.locks.contains_key(*nf) && self.payable(node, nf))
            .take(eth_vault::PAYOUTS_MAX)
            .copied()
            .collect();
        if legs.is_empty() {
            return None;
        }
        let state = rpc.vault_state(&row.addr).ok()?;
        let (base, tip) = rpc.fees().ok()?;
        // half the signers' ceiling: room for the fee to move between this reading and theirs
        let cap = refund_ceiling_wei(base, tip, legs.len(), row.set.signers.len()) / 2;
        let mut r = Round { vault, epoch: state.epoch, chain_id: rpc.chain_id().ok()?, legs, refund_cap_wei: cap, sigs: Vec::new() };
        self.co_sign(&mut r, node, rpc, &rows, &row).then_some((r, row.addr))
    }

    /// This node's proposals on its turn: a round of the payable burns ([`Self::propose`]) and this vault's Ether part move
    /// ([`Self::propose_part_move`]), each held in its slot and sent.
    fn propose_tick(&mut self, node: &Node, rpc: &EthRpc) -> Vec<WireMsg> {
        let mut out = Vec::new();
        if !Self::am_proposer(node) {
            return out;
        }
        let burns = self.propose(node, rpc).map(|x| (x, false));
        for ((r, row), part) in burns.into_iter().chain(self.propose_part_move(node, rpc).map(|x| (x, true))) {
            self.slots.entry(r.key_on(&row)).or_insert(Slot { round: r.clone(), row, passing_since_ms: None, sent: None, part });
            out.extend(Self::wire(&r));
        }
        out
    }

    /// ⭐ A-F359 — PROPOSE THIS VAULT'S ETHER PART MOVE while its part is at rest: one leg, the part's id, no refund, on the CURRENT
    /// row's contract, signed by this node first ([`Self::co_sign`], which judges it: the receiving vault's consent to its current
    /// key, the part exactly, the contract able to pay it). Not while a round of it is held: a held round that stops judging (the
    /// receiving vault re-keyed) leaves its slot at settlement, and the next turn proposes it to the key the consent names then.
    fn propose_part_move(&mut self, node: &Node, rpc: &EthRpc) -> Option<(Round, Address)> {
        let leg = rebalance_leg_id(node, node.vault_here())?;
        if self.slots.values().any(|s| s.round.legs == [leg]) {
            return None;
        }
        let rows = rows(node);
        let row = rows.iter().find(|r| r.current)?.clone();
        let state = rpc.vault_state(&row.addr).ok()?;
        let mut r = Round { vault: node.vault_here(), epoch: state.epoch, chain_id: rpc.chain_id().ok()?, legs: vec![leg], refund_cap_wei: 0, sigs: Vec::new() };
        Self::part_move(node, &r)?;
        // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line — custody's own move between its own vaults; no user, amount or address
        eprintln!("[eth-payout] PROPOSING the rebalance's Ether move to the receiving vault's consented contract");
        self.co_sign(&mut r, node, rpc, &rows, &row).then_some((r, row.addr))
    }

    /// Has THIS custodian's own lane signed an Ether move of vault `from`'s part? Its lock under the part's leg, kept in its book
    /// until the slot closes ([`Self::prune_rebalance_locks`]): a custodian signs a part's move or its cancel, never both
    /// (`Node::own_rebalance_sigs`).
    #[must_use]
    pub fn rebalance_signed(&self, node: &Node, from: u32) -> bool {
        rebalance_leg_id(node, from).is_some_and(|id| self.book.locks.contains_key(&id))
    }

    /// Did THIS custodian's own source show vault `from`'s Ether part arrive at the contract of the key its vault consented to?
    /// Read on the lane's own poll ([`Self::check_rebalance_arrivals`]).
    #[must_use]
    pub fn rebalance_arrived(&self, node: &Node, from: u32) -> bool {
        rebalance_leg_id(node, from).is_some_and(|id| self.rebalance_seen.contains(&id))
    }

    /// ⭐ A-F359 — THE POLL'S LOOK FOR THE ETHER PARTS FOR THIS CUSTODIAN'S VAULT: for each slot naming its vault with an Ether leg,
    /// a payment SENT (`Paid`, never `SetAside`: ether kept in the giver's `owed` for a contract that cannot collect it never
    /// arrived) under the part's payout id to a live row of this vault (the consented key's, or a replaced one's that hands its ether
    /// on), of at least the part, at or below this node's own finalized block, by a contract running the vault's code at that block
    /// that is no row of this vault ([`part_paid`]). Two pages of its logs a poll per part, one forward from the newest block
    /// searched and one back from the oldest, so every block is read once and a restart reads the history again; a page not
    /// answered is asked again.
    /// CACHE-ONLY: this custodian's own view of Ethereum; it decides only what THIS custodian signs (the take).
    /// O1-INFINITY-REVIEWED: the slots naming this vault (at most one a giving vault), two pages each a poll
    fn check_rebalance_arrivals(&mut self, node: &Node, rpc: &EthRpc) {
        let here = node.vault_here();
        let eth = crate::peg::ETH_PEG_ASSET_ID;
        let incoming: BTreeMap<[u8; 32], u32> = node
            .peg()
            .vault_parts_all()
            .filter(|(_, p)| node.custodian_id().is_some() && p.into == here && p.legs.iter().any(|l| l.asset == eth))
            .filter_map(|(f, _)| Some((rebalance_leg_id(node, f)?, f)))
            .collect();
        self.rebalance_seen.retain(|l| incoming.contains_key(l));
        self.rebalance_cursor.retain(|l, _| incoming.contains_key(l));
        let (Ok(n), own) = (rpc.finalized_block(), rows(node).into_iter().map(|r| r.addr).collect::<BTreeSet<Address>>()) else { return };
        for (leg, from) in incoming {
            let Some(wei) = part_wei(node, from).filter(|_| !self.rebalance_seen.contains(&leg)) else { continue };
            let (mut lo, mut hi) = self.rebalance_cursor.get(&leg).copied().unwrap_or((n.saturating_add(1), n));
            let fwd = (hi < n).then(|| (hi + 1, n.min(hi.saturating_add(LOG_PAGE_BLOCKS))));
            let back = (lo > 0).then(|| (lo.saturating_sub(LOG_PAGE_BLOCKS), lo - 1));
            for (a, b) in fwd.into_iter().chain(back) {
                // CACHE-ONLY: the part's id derives from the carve's slot (CHAIN-OBJECT); the search reads this node's own source
                let id = payout_id(&leg);
                let Some(found) = rpc.sent_logs(&id, a, b).ok().and_then(|logs| part_paid(rpc, &logs, wei, &own, n)) else { continue };
                if found {
                    // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line — custody's own move between its own vaults; no user, amount or address
                    eprintln!("[eth-payout] a rebalance's Ether part arrived at this vault's consented contract");
                    self.rebalance_seen.insert(leg);
                }
                (lo, hi) = (lo.min(a), hi.max(b));
            }
            self.rebalance_cursor.insert(leg, (lo, hi));
        }
    }

    /// Send `pay` for a round whose signatures pass: the proposer at once, any other signer a slot later (a second send
    /// of the same round is refused by the vault's `paid` set and costs only its sender's gas).
    fn send_if_passing(&mut self, id: &[u8; 32], node: &Node, rpc: &EthRpc, now_ms: u64) {
        let Some(slot) = self.slots.get(id) else { return };
        if slot.sent.is_some() {
            return;
        }
        let (r, at) = (slot.round.clone(), slot.row);
        // A-F336 (ETH): judged, signed and sent on the row the round is signed on, the first send that row's turn
        let rows = rows(node);
        let Some(row) = rows.iter().find(|x| x.addr == at).cloned() else { return };
        let Some(judged) = self.judge(&r, node, rpc, &rows, &row) else { return };
        let (payouts, digest) = judged;
        if !eth_vault::passes(&digest, &row.set, &r.contract_sigs()) {
            return;
        }
        let Some(slot) = self.slots.get_mut(id) else { return };
        let since = *slot.passing_since_ms.get_or_insert(now_ms);
        if !Self::turn(node, &row) && now_ms.saturating_sub(since) < crate::btc_payout::PROPOSER_SLOT_MS {
            return;
        }
        let (set, addr) = (row.set, row.addr);
        let Some((key, _)) = own_key(&set) else { return };
        let Some(me) = eth_vault::address_of_secret(&key) else { return };
        let Some(data) = eth_vault::pay_calldata(&payouts, &[], r.refund_cap_wei, &set, &r.contract_sigs()) else { return };
        let (Ok((base, tip)), Ok(nonce)) = (rpc.fees(), rpc.nonce_pending(&me)) else { return };
        let tx = crate::eth_tx::Tx1559 {
            chain_id: r.chain_id,
            nonce,
            max_priority_fee_per_gas: tip,
            max_fee_per_gas: base.saturating_mul(2).saturating_add(tip),
            gas_limit: gas_bound(r.legs.len(), r.sigs.len()),
            to: Some(addr),
            value: 0,
            data,
        };
        if !Self::gas_ready(rpc, &me, tx.gas_limit, tx.max_fee_per_gas, "a passed payout round") {
            return;
        }
        // its receipt is this node's own evidence (`own_final`): a hash no earlier run's transaction had
        let Some(raw) = tx.sign_fresh(&key) else { return };
        match rpc.send_raw(&raw) {
            Ok(hash) => {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line, no nullifier, address or amount
                eprintln!("[eth-payout] a payout round passed and was sent to the vault");
                if let Some(s) = self.slots.get_mut(id) {
                    s.sent = Some(hash);
                }
            }
            Err(e) => eprintln!("[eth-payout] the Ethereum node did not take the payout: {e}"),
        }
    }

    /// F5: what Ethereum made final, by this node's own reading at ONE finalized block N (A-F319: whatever leaves the book raises the
    /// floor to N): the rounds whose every id their contract shows PAID are released, the burns the chain released leave the book, the
    /// hand-overs paid are done.
    fn settle(&mut self, node: &mut Node, rpc: &EthRpc) {
        let rows = rows(node);
        let Some(coin) = crate::bridge_assets::by_ticker("ETH") else { return };
        // ⭐ A-F351 — CACHE-ONLY: each deposit this node's own source showed swept is named in its release until the chain applies it
        self.release_swept(node, coin.coin_ledger);
        let Ok(n) = rpc.finalized_block() else { return };
        if rows.is_empty() {
            return;
        }
        let rounds = self.settle_rounds(node, rpc, n, coin.coin_ledger);
        let burns = self.settle_book(node, rpc, &rows, n);
        // CACHE-ONLY: this node's own hand-overs in flight, dropped once its own source shows them paid or their row gives no more
        self.settle_handovers(node, rpc, &rows, n);
        self.witness(&rows, rpc, n);
        if rounds || burns {
            self.save();
        }
    }

    /// ⭐ A-F354 — what this lane's settlement floor may stand on (`node_files::SettleFloor::watch`), read by the runtime after the
    /// payout lane took in the tick's burns and before it ticks this lane: whether nothing of ether was ever minted on this node's
    /// chain, the node's gap count and ether's minted mark.
    /// CACHE-ONLY: this node's own record; it decides only its own issuance hold.
    pub fn watch_floor(&mut self, node: &Node) {
        let coin = crate::peg::COIN_ETH_ASSET_ID;
        self.floor.watch(&self.book_path, node.coin_untouched(coin), node.payout_gaps(), node.coin_minted_mark(coin));
    }

    /// ⭐ A-F341 v16 (Codex review of 1253e4617, REVIEW 75a86fb22a5c018f: recovery without a new payout or hand-over) — A WITNESS
    /// THIS NODE PAYS FOR ITSELF, while its settlement floor is unknown and no payout it sent is in flight (that payout's receipt
    /// recovers it, `settle_rounds`): one transfer of nothing from this custodian's own Ethereum account to itself, at its own gas
    /// as every send it makes, signed with a nonce the OS freshened (`sign_fresh`), so it is a transaction first made in this run
    /// and mined after every payment the lost record covered. The vault is untouched, so every reserve reading is exactly as it
    /// was. Its receipt final in this node's own source makes the floor known (`SettleFloor::witnessed`, durable before it lifts
    /// the hold), and with it the issuance and the hand-overs the unknown floor held. One in flight, kept beside the book BEFORE it
    /// is handed to Ethereum, so a restart follows it and never pays a second (Codex REVIEW 56ff110f796c7060); sent again only once
    /// it can never land: Ethereum dropped it (nothing holds its nonce) or the finalized block used its nonce for another
    /// transaction. A custodian short of gas is told so and stays held. (A-F354: after a gap it does not wait for a payout in
    /// flight, whose landing no longer counts.)
    fn witness(&mut self, rows: &[Row], rpc: &EthRpc, n: u64) {
        if !self.floor.wants_witness() || (self.floor.own_payout_counts() && self.slots.values().any(|s| s.sent.is_some())) {
            return;
        }
        let Some(cur) = rows.iter().find(|r| r.current) else { return };
        let Some((key, _)) = own_key(&cur.set) else { return };
        let Some(me) = eth_vault::address_of_secret(&key) else { return };
        if let Some(w) = self.floor.witness_in_flight() {
            let hash = w.lapse;
            let Ok(sent) = w.id.parse::<u64>() else { return };
            // its nonce read before its receipt: a witness mined between the two reads has its receipt by the second
            let used = rpc.nonce_finalized(&me).is_ok_and(|done| done > sent) || rpc.nonce_pending(&me).is_ok_and(|next| next <= sent);
            if let Some(b) = own_final(rpc, Some(hash), n) {
                self.floor.witnessed(b, &self.book_path); // CACHE-ONLY: this node's own settlement record, written beside its book
            } else if used && rpc.receipt(&hash).is_ok_and(|r| r.is_none()) {
                self.floor.witness_lapsed();
            }
            return;
        }
        let (Ok(chain_id), Ok((base, tip)), Ok(nonce)) = (rpc.chain_id(), rpc.fees(), rpc.nonce_pending(&me)) else { return };
        let tx = crate::eth_tx::Tx1559 {
            chain_id,
            nonce,
            max_priority_fee_per_gas: tip,
            max_fee_per_gas: base.saturating_mul(2).saturating_add(tip),
            gas_limit: WITNESS_GAS,
            to: Some(me),
            value: 0,
            data: Vec::new(),
        };
        if !Self::gas_ready(rpc, &me, tx.gas_limit, tx.max_fee_per_gas, "a witness of this node's own source (its settlement record was lost)") {
            return;
        }
        let Some(raw) = tx.sign_fresh(&key) else { return };
        // kept first: a witness that never reached Ethereum lapses by the rule above (its nonce stays free); one that could not
        // be kept is never handed over, so no restart can pay for it twice (Codex REVIEW 01d2dec7dc2bfdaa)
        if !self.floor.witness_sent(crate::node_files::Witness { id: nonce.to_string(), lapse: crate::eth_tx::tx_hash(&raw) }, &self.book_path) {
            eprintln!("[eth-payout] ⛔ its settlement record lost, the witness could not be kept beside the book, so it was not sent: the hold stays");
            return;
        }
        match rpc.send_raw(&raw) {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line; the transfer is this custodian's own account to itself, of nothing
            Ok(_) => eprintln!("[eth-payout] its settlement record lost, this node sent a witness of its own source (its own gas; the vault untouched)"),
            Err(e) => eprintln!("[eth-payout] the Ethereum node did not take the witness: {e}"),
        }
    }

    /// ⭐ A-F359 — THE PART MOVES IN FLIGHT leave their slots, no burn released: one its row's contract shows paid at block N; one on the
    /// CURRENT row that no longer judges to the payout the chain names now — the receiving vault re-keyed (the next turn proposes it
    /// again under the same lock, on the same contract, so its one `paid` id pays it once), or the part is no longer at rest (its slot
    /// was taken or cancelled). One on a replaced row is let go by [`Self::unlock_dead`] like any round. A part's lock stays in the
    /// book while its slot is open — the record that this custodian signed its move, so it never signs its cancel — and leaves with
    /// the slot ([`Self::prune_rebalance_locks`]). `true` when the book changed.
    fn settle_part_moves(&mut self, node: &Node, rpc: &EthRpc, n: u64) -> bool {
        let rows = rows(node);
        let current = rows.iter().find(|r| r.current).map(|r| r.addr);
        let done: Vec<[u8; 32]> = self
            .slots
            .iter()
            .filter(|(_, s)| s.part)
            .filter(|(_, s)| {
                s.round.legs.first().is_some_and(|l| rpc.paid_at(&s.row, &payout_id(l), n) == Ok(true))
                    || (Some(s.row) == current && self.row_of(&s.round, node, &rows).is_none())
            })
            .map(|(k, _)| *k)
            .collect();
        for k in &done {
            self.slots.remove(k);
        }
        self.prune_rebalance_locks(rebalance_leg_id(node, node.vault_here()))
    }

    /// ⭐ A-F359 — a lock under no booked burn and no part at rest of this vault (`held`, its leg) is dropped: a part's lock lives while
    /// its slot is open. `true` when any left.
    /// O1-FOOTPRINT-REVIEWED: what remains is one lock a booked burn plus at most one part's
    fn prune_rebalance_locks(&mut self, held: Option<[u8; 32]>) -> bool {
        let before = self.book.locks.len();
        let owed = &self.book.obligations;
        self.book.locks.retain(|nf, _| owed.contains_key(nf) || Some(*nf) == held);
        self.book.locks.len() != before
    }

    /// The rounds in flight whose every id the contract of the row each is signed on (A-F336) shows PAID at block N: released under
    /// the round's own id (the one every custodian's release confirmation names), their burns out of the book; a round none of whose
    /// burns is owed any more is dropped. `true` when the book changed.
    fn settle_rounds(&mut self, node: &mut Node, rpc: &EthRpc, n: u64, coin_ledger: u32) -> bool {
        let mut moved = self.settle_part_moves(node, rpc, n);
        for id in self.slots.keys().copied().collect::<Vec<_>>() {
            let Some(slot) = self.slots.get(&id).filter(|s| !s.part) else { continue };
            let (legs, addr, release_id) = (slot.round.legs.clone(), slot.row, slot.round.id());
            // CACHE-ONLY: the round's transaction as this node sent it in this run, final in its own source (`SettleFloor::settled_own`)
            if let Some(b) = own_final(rpc, slot.sent, n) {
                self.floor.settled_own(b, &self.book_path); // CACHE-ONLY: this node's own settlement record, written beside its book
            }
            if legs.iter().all(|nf| rpc.paid_at(&addr, &payout_id(nf), n).unwrap_or(false)) {
                #[cfg(all(test, feature = "pins-harness"))]
                {
                    self.final_sale = final_ether_sale(&self.book, &slot.round, addr);
                    if let Some(sale) = self.final_sale {
                        use crate::test_census::payouts::{observed, DirectSale};
                        observed(DirectSale::Ether(sale));
                    }
                }
                // the solvency reading never falls back below the block this source showed these paid at
                self.floor.settled(n); // CACHE-ONLY: this node's own source shows these paid at block N
                let ledger = node.ledger_here(coin_ledger);
                node.queue_own_release(ledger, release_id, legs.clone(), Vec::new());
                for nf in &legs {
                    // CACHE-ONLY: a release this node's own source watched Ethereum make final; the burn applied long before
                    let _ = node.settle_reserve_release_observed(nf);
                    self.book.obligations.remove(nf);
                    self.book.locks.remove(nf);
                }
                eprintln!("[eth-payout] ⭐ SETTLED — a payout round is paid at Ethereum's finalized block");
                self.slots.remove(&id);
                moved = true;
            } else if legs.iter().all(|nf| !node.peg().release_pending(nf)) {
                self.slots.remove(&id);
            }
        }
        moved
    }

    /// ⭐ A-F340 — the booked burns the chain RELEASED: pending no more, and not dormant (`node_files::BurnTags::dormant`: a burn an
    /// adopt abandoned is not on this node's chain at all, so nothing pays it; it stays in the book for its burn's return, neither
    /// searched nor settled).
    /// CACHE-ONLY: a read of this node's own chain state over its own book.
    fn released_legs(&self, node: &Node) -> Vec<[u8; 32]> {
        self.book.obligations.keys().filter(|nf| !node.peg().release_pending(nf) && !self.tags.dormant(node, nf)).copied().collect()
    }

    /// A-F319 — CACHE-ONLY: a burn the chain released (custodians saw it paid) leaves the book only once this node's own source shows
    /// it paid: by a live row's contract at block N ([`Self::live_paid`]; the floor rises to N), or, for up to [`LOCATE_LEGS`] others
    /// a poll in turn, by its id in a payment of the vault's own code at block P ≤ N ([`Self::locate`]; the floor rises to P). A
    /// source still behind keeps it owed (DB-125: never on a transient; a release confirmed on chain forgets the nullifier, so
    /// `is_burned` is no test of it). `true` when any left.
    /// O1-INFINITY-REVIEWED: the burns booked (each leaves once settled) and up to LOCATE_LEGS pages of logs
    fn settle_book(&mut self, node: &Node, rpc: &EthRpc, rows: &[Row], n: u64) -> bool {
        let released = self.released_legs(node);
        let mut settled: Vec<([u8; 32], u64)> = Vec::new();
        let mut unseen: Vec<[u8; 32]> = Vec::new();
        for nf in released {
            match Self::live_paid(rpc, rows, &nf, n) {
                Some(true) => settled.push((nf, n)),
                Some(false) => unseen.push(nf),
                None => {}
            }
        }
        let start = unseen.iter().position(|nf| Some(*nf) > self.locate_from).unwrap_or(0);
        for nf in unseen.iter().cycle().skip(start).take(unseen.len().min(LOCATE_LEGS)).copied().collect::<Vec<_>>() {
            self.locate_from = Some(nf);
            let Some(ob) = self.book.obligations.get(&nf).cloned() else { continue };
            if let Some(p) = self.locate(rpc, &nf, &ob, n) {
                settled.push((nf, p));
            }
        }
        for (nf, at) in &settled {
            // CACHE-ONLY: this node's own source shows it paid at block `at` (its own `paid` id, or a payment of the vault's code)
            self.floor.settled(*at);
            self.floor.unfollow(nf);
            self.book.obligations.remove(nf);
            self.book.locks.remove(nf);
        }
        !settled.is_empty() || !unseen.is_empty()
    }

    /// ⭐ A-F334 (ETH) — a hand-over its contract shows paid at block N, or whose contract is no longer a live row that gives
    /// ([`giving`]), is done.
    fn settle_handovers(&mut self, node: &Node, rpc: &EthRpc, rows: &[Row], n: u64) {
        let live: BTreeSet<Address> = giving(node, rows).map(|r| r.addr).collect();
        self.handovers.retain(|id, s| live.contains(&s.h.from) && rpc.paid_at(&s.h.from, id, n) != Ok(true));
    }

    /// ⭐ A-F334/A-F336 (ETH) — each poll: every live row that gives ([`giving`]) is handed over by its OWN members (one that left
    /// the vault included: it signs with its key in that row's set), the proposer of that row's turn first; a hand-over held is sent
    /// once it passes, given to the mesh until sent, and sent again if Ethereum made its send final reverted; a round signed on a
    /// replaced row that its contract can no longer pay is let go ([`Self::unlock_dead`]).
    fn handover_tick(&mut self, node: &Node, rpc: &EthRpc, now_ms: u64) -> Vec<WireMsg> {
        let mut out = Vec::new();
        let rows = rows(node);
        self.unlock_dead(node, rpc, &rows);
        for row in giving(node, &rows) {
            if Self::turn(node, row) {
                if let Some(h) = self.propose_handover(node, rpc, &rows, row) {
                    out.extend(h.encode().map(WireMsg::EthHandover));
                    self.hold_handover(h);
                }
            }
        }
        for id in self.handovers.keys().copied().collect::<Vec<_>>() {
            self.send_handover(&id, node, rpc, &rows, now_ms);
            if let Some(s) = self.handovers.get(&id) {
                if s.sent.is_none() {
                    out.extend(s.h.encode().map(WireMsg::EthHandover));
                }
            }
        }
        out
    }

    /// ⭐ JUDGE A HAND-OVER ON THIS NODE'S OWN CHAIN AND SOURCE: its giving row and digest, or `None`. It must move a live row's contract
    /// (one this node's chain derives) that is not [`dest`] to [`dest`] — a replaced row to its vault's current contract, or while the
    /// vault's merge is due any of its rows to the RECEIVING vault's current contract (A-F358, R7); the amount must be all that
    /// contract held beyond `owedTotal` at its block (finalized here, no lower than the settlement floor); the contract must still be
    /// able to pay it and not have paid it; and no round this node holds on that row may still be payable from it (a round signed before
    /// the re-key is paid first).
    fn judge_handover(&self, h: &Handover, node: &Node, rpc: &EthRpc, rows: &[Row]) -> Option<(Row, [u8; 32])> {
        let row = giving(node, rows).find(|r| r.addr == h.from)?;
        if h.vault != node.vault_here() || Some(h.to) != dest(node) || h.wei == 0 || rpc.chain_id().ok()? != h.chain_id {
            return None;
        }
        if rpc.code_hash_finalized(&h.from).ok()? != eth_vault::VAULT_RUNTIME_CODE_HASH {
            return None;
        }
        let state = rpc.vault_state(&h.from).ok()?;
        if state.epoch != h.epoch || state.signer_set_hash != row.set.hash(state.epoch) {
            return None;
        }
        let n = rpc.finalized_block().ok()?;
        if self.floor.reading()? > h.at_block || h.at_block > n {
            return None;
        }
        let free_at = |b: u64| -> Option<u128> { Some(rpc.balance_at(&h.from, b).ok()?.saturating_sub(rpc.owed_total_at(&h.from, b).ok()?)) };
        let now = free_at(n)?;
        if free_at(h.at_block)? != h.wei || now < h.wei || rpc.paid_at(&h.from, &h.id(), n).ok()? {
            return None;
        }
        // a round this node holds on that row that passes and the contract can pay is sent and paid first; one that does not pass
        // waits for nothing (a split of the signers between two rounds never passes) and is let go once the contract cannot pay it
        if self.slots.values().any(|s| s.row == h.from && self.passes_on(&s.round, node, row) && self.round_total(node, &s.round).is_some_and(|t| t <= now)) {
            return None;
        }
        Some((row.clone(), h.digest()))
    }

    /// Whether this node holds `r` with signatures that pass `row`'s set: it will be sent and paid from that row's contract.
    fn passes_on(&self, r: &Round, node: &Node, row: &Row) -> bool {
        // CACHE-ONLY: the payouts this node's own book (or the carve's slot, A-F359) rebuilds for a round it holds; it decides only
        // whether this node waits
        let rebuilt = self.payouts(node, r);
        rebuilt.is_some_and(|p| {
            eth_vault::passes(&eth_vault::pay_digest(r.chain_id, &row.addr, r.epoch, &p, &[], r.refund_cap_wei), &row.set, &r.contract_sigs())
        })
    }

    /// Add this custodian's signature to a hand-over it agrees with, with its key in the replaced row's set: `true` when it changed.
    fn co_sign_handover(&self, h: &mut Handover, node: &Node, rpc: &EthRpc, rows: &[Row]) -> bool {
        let Some(judged) = self.judge_handover(h, node, rpc, rows) else { return false };
        let (row, digest) = judged;
        let Some((key, index)) = own_key(&row.set) else { return false };
        if h.sigs.iter().any(|s| s.index == index) {
            return false;
        }
        let Some((v, r, s)) = eth_vault::sign(&key, &digest) else { return false };
        h.sigs.push(RoundSig { index, v, r, s });
        h.sigs.sort_by_key(|s| s.index);
        true
    }

    /// Keep a hand-over, its signatures merged into one held under the same id: at most one a replaced contract, the one read at the
    /// latest block. `true` when this node now holds it with more signatures than before.
    fn hold_handover(&mut self, h: Handover) -> bool {
        if self.handovers.values().any(|s| s.h.from == h.from && s.h.at_block > h.at_block) {
            return false;
        }
        self.handovers.retain(|_, s| s.h.from != h.from || s.h.at_block == h.at_block);
        let id = h.id();
        let held = self.handovers.get(&id).map_or(0, |s| s.h.sigs.len());
        let slot = self.handovers.entry(id).or_insert(HSlot { h: h.clone(), passing_since_ms: None, sent: None });
        let mut all: BTreeMap<u32, RoundSig> = slot.h.sigs.iter().map(|s| (s.index, *s)).collect();
        for s in &h.sigs {
            all.entry(s.index).or_insert(*s);
        }
        slot.h.sigs = all.into_values().collect();
        slot.h.sigs.len() > held
    }

    /// The hand-over of `row` this node proposes on its turn, signed by it first: all of the contract's free ether at the finalized
    /// block, when it is due ([`handover_due`]) and no hand-over of that contract this node holds still stands. While its vault's
    /// merge is due every wei is due (A-F358, R7: the receiving vault accepts the ledgers only once its own source sees all of it).
    fn propose_handover(&self, node: &Node, rpc: &EthRpc, rows: &[Row], row: &Row) -> Option<Handover> {
        if self.handovers.values().any(|s| s.h.from == row.addr && self.judge_handover(&s.h, node, rpc, rows).is_some()) {
            return None;
        }
        let to = dest(node)?;
        let (n, rd) = self.reading(node, rpc, rows)?;
        let free = *rd.free.get(&row.addr)?;
        let (base, tip) = rpc.fees().ok()?;
        if !handover_due(free, refund_ceiling_wei(base, tip, 1, row.set.signers.len()), node.own_vault_coins_leaving() || rd.short_without(Some(&row.addr))) {
            return None;
        }
        let epoch = rpc.vault_state(&row.addr).ok()?.epoch;
        let mut h = Handover { vault: node.vault_here(), chain_id: rpc.chain_id().ok()?, epoch, from: row.addr, to, at_block: n, wei: free, sigs: Vec::new() };
        self.co_sign_handover(&mut h, node, rpc, rows).then_some(h)
    }

    /// ⭐ A-F334 (ETH) — a hand-over from the mesh: judged on this node's own chain and source, every signature it carries checked (it
    /// carries its proposer's at least), co-signed by a member of the replaced row, the union kept; `(relay it, messages to send)`.
    pub fn on_handover(&mut self, bytes: &[u8], node: &Node) -> (bool, Vec<WireMsg>) {
        let Some(mut h) = Handover::decode(bytes) else { return (false, Vec::new()) };
        let Some(rpc) = EthRpc::from_env() else { return (false, Vec::new()) };
        let rows = rows(node);
        let Some(judged) = self.judge_handover(&h, node, &rpc, &rows) else { return (false, Vec::new()) };
        let (row, digest) = judged;
        if h.sigs.is_empty() || eth_vault::signed_weight(&digest, &row.set, &h.contract_sigs()).is_none() {
            return (false, Vec::new());
        }
        self.co_sign_handover(&mut h, node, &rpc, &rows);
        let id = h.id();
        if !self.hold_handover(h) {
            return (false, Vec::new());
        }
        (true, self.handovers.get(&id).and_then(|s| s.h.encode()).map(WireMsg::EthHandover).into_iter().collect())
    }

    /// Send a passed hand-over to the replaced contract from this member's own account (it pays the gas; nothing is refunded): the row's
    /// proposer of the turn at once, any other signer a slot later. A send Ethereum made final reverted is sent again; a second send of
    /// a paid one is refused by `paid`.
    fn send_handover(&mut self, id: &[u8; 32], node: &Node, rpc: &EthRpc, rows: &[Row], now_ms: u64) {
        let Some(s) = self.handovers.get(id) else { return };
        if let Some(hash) = s.sent {
            if rpc.settled(&hash) != Ok(Some(false)) {
                return;
            }
        }
        let h = s.h.clone();
        let Some(judged) = self.judge_handover(&h, node, rpc, rows) else { return };
        let (row, digest) = judged;
        if !eth_vault::passes(&digest, &row.set, &h.contract_sigs()) {
            return;
        }
        let Some(s) = self.handovers.get_mut(id) else { return };
        s.sent = None;
        let since = *s.passing_since_ms.get_or_insert(now_ms);
        if !Self::turn(node, &row) && now_ms.saturating_sub(since) < crate::btc_payout::PROPOSER_SLOT_MS {
            return;
        }
        let Some((key, _)) = own_key(&row.set) else { return };
        let Some(me) = eth_vault::address_of_secret(&key) else { return };
        let Some(data) = eth_vault::pay_calldata(&h.payouts(), &[], 0, &row.set, &h.contract_sigs()) else { return };
        let (Ok((base, tip)), Ok(nonce)) = (rpc.fees(), rpc.nonce_pending(&me)) else { return };
        let tx = crate::eth_tx::Tx1559 {
            chain_id: h.chain_id,
            nonce,
            max_priority_fee_per_gas: tip,
            max_fee_per_gas: base.saturating_mul(2).saturating_add(tip),
            gas_limit: gas_bound(1, h.sigs.len()),
            to: Some(h.from),
            value: 0,
            data,
        };
        if !Self::gas_ready(rpc, &me, tx.gas_limit, tx.max_fee_per_gas, "a passed hand-over of a replaced key's contract") {
            return;
        }
        let Some(raw) = tx.sign(&key) else { return };
        match rpc.send_raw(&raw) {
            Ok(hash) => {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line; the vault's own contracts are public, no user is named
                eprintln!("[eth-payout] a replaced key's hand-over passed and was sent to its contract");
                if let Some(s) = self.handovers.get_mut(id) {
                    s.sent = Some(hash);
                }
            }
            Err(e) => eprintln!("[eth-payout] the Ethereum node did not take the hand-over: {e}"),
        }
    }

    /// ⭐ A-F336 (ETH) — A ROUND ITS ROW CAN NO LONGER PAY IS LET GO: a round this node holds on a replaced row is dropped and its locks
    /// (F4) released when that row's contract, read at one finalized block, holds less than the round pays out, holds nothing the vault
    /// needs (the vault covers what it owes without it), has no booked deposit still to sweep into it, and has paid none of the round's
    /// legs; one held on a row no longer live is let go when its contract paid none of them. Its legs are owed again and proposed on
    /// the current row. Without it, a leg signed into a round that a hand-over emptied stayed locked for ever. Such a round can still be
    /// paid there only with ether sent to that contract afterwards (no deposit is booked to it any more): never the reserve's.
    /// O1-INFINITY-REVIEWED: the rounds in flight (each leaves once settled or let go)
    fn unlock_dead(&mut self, node: &Node, rpc: &EthRpc, rows: &[Row]) {
        let Some((n, rd)) = self.reading(node, rpc, rows) else { return };
        let mut dead = Vec::new();
        for (key, s) in &self.slots {
            let row = rows.iter().find(|r| r.addr == s.row);
            if row.is_some_and(|r| r.current) {
                continue;
            }
            let unpaid = s.round.legs.iter().all(|nf| rpc.paid_at(&s.row, &payout_id(nf), n) == Ok(false));
            let gone = row.is_none()
                || (!self.book.deposits.values().any(|(v, _)| *v == s.row)
                    && !rd.short_without(Some(&s.row))
                    && rd.free.get(&s.row).zip(self.round_total(node, &s.round)).is_some_and(|(f, t)| *f < t));
            if unpaid && gone {
                dead.push(*key);
            }
        }
        for key in &dead {
            if let Some(s) = self.slots.remove(key) {
                for nf in &s.round.legs {
                    if self.book.locks.get(nf) == Some(key) {
                        self.book.locks.remove(nf);
                    }
                }
            }
        }
        if !dead.is_empty() {
            self.save();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B3-GAS — a custodian sends only when its own Ethereum account covers the send's worst-case gas at the newest block: covered
    /// it sends; short by any amount it waits (and says which account to fund); a source that does not answer is a wait, never a
    /// send. The source is a loopback JSON-RPC server answering `eth_getBalance` with 1 ether.
    /// TWO-PARTY-REVIEWED: the other side is an Ethereum node's JSON-RPC answer; anvil's is the native-swaps netsim proof's.
    /// LOCAL-STORAGE-REQUIRED: none on disk — the writes are the loopback server's HTTP answers.
    /// bound: two answers of under 200 bytes, on sockets closed at once.
    #[test]
    fn a_send_waits_for_gas_until_the_custodians_own_account_covers_it() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let url = format!("http://{}", listener.local_addr().expect("its address"));
        let server = std::thread::spawn(move || {
            let mut answered = 0u32;
            for _ in 0..2 {
                let Ok((mut s, _)) = listener.accept() else { break };
                let mut buf = [0u8; 4096];
                if s.read(&mut buf).is_err() {
                    continue;
                }
                let body = r#"{"jsonrpc":"2.0","id":1,"result":"0xde0b6b3a7640000"}"#;
                if write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).is_ok() {
                    answered += 1;
                }
            }
            answered
        });
        let rpc = EthRpc::at(&url).expect("a loopback source");
        let me = [0x42u8; 20];
        assert!(EthPayoutLane::gas_ready(&rpc, &me, 21_000, 1_000_000_000, "a test send"), "1 ether covers 21,000 gas at 1 gwei");
        assert!(!EthPayoutLane::gas_ready(&rpc, &me, 21_000, 100_000_000_000_000, "a test send"), "⛔ a send short of gas was sent");
        assert_eq!(server.join().expect("the server ends"), 2, "CALIBRATION: both reads were the server's answers");
        let gone = EthRpc::at(&url).expect("the same source, now closed");
        assert!(!EthPayoutLane::gas_ready(&gone, &me, 1, 1, "a test send"), "⛔ a source that did not answer let a send go");
    }

    /// PILLAR 11 (S-UNTESTED, lane speed5-tests, 2026-12-10): B3-SWEEP's book rule, read from this node's own Ethereum source at the
    /// finalized block. A minted deposit whose one-time address is EMPTY with its forwarder STANDING is swept for good and leaves the
    /// book (saved, so a restarted node reads it gone); one whose address still holds ether stays, waiting for the sweep; one whose
    /// address is empty with NO forwarder yet stays too (not swept: an empty address alone proves nothing). The rule is
    /// `prune_swept`, which every node runs each poll (A-F334: a departed member's book drops its swept deposits too). A loopback
    /// source answers each read by its address and counts them.
    /// TWO-PARTY-REVIEWED: the second party is the Ethereum chain the source reads; the sweep's on-chain effect is the
    /// native-swaps check on a local chain. bound: six answers of under 200 bytes, on sockets closed at once.
    /// LOCAL-STORAGE-REQUIRED: the test reads back the custody book the lane already keeps (its existing file, in a temp dir)
    /// bound: one book of three rows, removed when the test ends
    #[test]
    fn a_minted_deposit_leaves_the_sweep_book_only_once_its_address_is_empty_and_its_forwarder_stands() {
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("usdm_eth_sweep_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        crate::persist::with_thread_node_files_for_test(Some((dir.clone(), 47_302)), || {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
            let url = format!("http://{}", listener.local_addr().expect("its address"));
            let (swept, waiting, bare) = ([0xA1u8; 20], [0xB2u8; 20], [0xC3u8; 20]);
            let server = std::thread::spawn(move || {
                let mut answered = 0u32;
                for _ in 0..6 {
                    let Ok((mut s, _)) = listener.accept() else { break };
                    let mut buf = [0u8; 4096];
                    let Ok(n) = s.read(&mut buf) else { continue };
                    let req = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                    let result = match (req.contains("eth_getbalance"), req.contains("a1a1a1"), req.contains("b2b2b2")) {
                        (true, _, true) => "\"0x2386f26fc10000\"", // 0.01 ether still at the address
                        (true, _, _) => "\"0x0\"",
                        (false, true, _) => "\"0x6000\"", // the forwarder's code stands
                        (false, _, _) => "\"0x\"",
                    };
                    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
                    if write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).is_ok() {
                        answered += 1;
                    }
                }
                answered
            });
            let rpc = EthRpc::at(&url).expect("a loopback source");
            let vault = [0x77u8; 20];
            let mut lane = EthPayoutLane::new();
            lane.book.deposits.insert([1; 32], (vault, swept));
            lane.book.deposits.insert([2; 32], (vault, waiting));
            lane.book.deposits.insert([3; 32], (vault, bare));
            // A-F334 (ETH): the book rule runs on every node each poll (`sweep_tick`), apart from the sweep sent on a turn
            lane.prune_swept(&rpc);
            assert_eq!(server.join().expect("the server ends"), 6, "CALIBRATION: each deposit's balance and code were the source's answers");
            assert!(!lane.book.deposits.contains_key(&[1; 32]), "⛔ a deposit swept for good (empty, forwarder standing) stayed in the book");
            assert!(lane.book.deposits.contains_key(&[2; 32]), "⛔ a deposit whose address still holds ether left the book unswept");
            assert!(lane.book.deposits.contains_key(&[3; 32]), "⛔ an empty address with no forwarder was taken as swept");
            let reopened = EthPayoutLane::new();
            let held: Vec<[u8; 32]> = reopened.book.deposits.keys().copied().collect();
            assert_eq!(held, vec![[2; 32], [3; 32]], "the book a restarted node opens is the one the sweep left");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// PILLAR 11 (S-UNTESTED, lane speed5-tests, 2026-12-10): a node whose chain holds NO vault key row deploys nothing and sends
    /// nothing. `deploy_if_missing` derives the vault from the chain's current key row (`vault_of`) before it reads anything, so with
    /// none it records no deployment and never asks its Ethereum source; `send_if_passing` sends only a round this node holds as a
    /// slot, so an id it does not hold leaves the lane unchanged. The source here is a loopback listener that counts every
    /// connection: it must see none.
    /// TWO-PARTY-REVIEWED: the deployment and the payout on a real local chain are the native-swaps check; this pins the refusal
    /// side of one custodian. LOCAL-STORAGE-REQUIRED: a genesis node's own temp datadir, nothing read back as authority
    /// bound: one genesis node's files, removed when the test ends
    #[test]
    fn a_node_with_no_vault_row_deploys_nothing_and_sends_no_round_it_does_not_hold() {
        let dir = std::env::temp_dir().join(format!("usdm_eth_deploy_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        crate::persist::with_thread_node_files_for_test(Some((dir.clone(), 47_303)), || {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
            listener.set_nonblocking(true).expect("a non-blocking listener");
            let rpc = EthRpc::at(&format!("http://{}", listener.local_addr().expect("its address"))).expect("a loopback source");
            let node = Node::new(crate::block::genesis_block()).expect("a genesis node");
            assert!(vault_of(&node).is_none(), "CALIBRATION: a genesis chain holds no vault key row");
            let mut lane = EthPayoutLane::new();
            lane.deploy_if_missing(&node, &rpc, 1_000);
            assert!(lane.deploy_sent_ms.is_empty(), "⛔ a deployment was recorded for a vault the chain does not name");
            lane.send_if_passing(&[9; 32], &node, &rpc, 1_000);
            assert!(lane.slots.is_empty(), "⛔ a round this node does not hold was made or sent");
            assert!(listener.accept().is_err(), "⛔ the Ethereum source was asked by a node with nothing to deploy or send");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ob(atoms: u64) -> EthObligation {
        EthObligation { release_atoms: atoms, redeem_to: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed".into(), burn_height: 1, pay_after: 0 }
    }

    /// ⭐ E4 PIN — A ROUND MEANS ONLY WHAT THE SIGNER'S OWN BOOK OWES: the payouts are rebuilt from the book (no address or
    /// amount rides the round), each is its release minus its share of the refund cap so the vault never pays out more than
    /// the burns released, a leg the book does not hold or a share above its bound is refused, and the round decodes only
    /// in its one bounded shape.
    /// TWO-PARTY-REVIEWED: this pin is one custodian's book arithmetic and the round's shape; the two-side claim (two
    /// custodians' nodes each rebuild the same payouts from their own books and their signatures pass the deployed vault on a
    /// local Ethereum chain) is the real-node check of row B3-E4-RUN in scratchpad/scope/build/native.tsv.
    #[test]
    fn a_round_pays_exactly_what_the_book_owes_and_never_more_than_the_burns_released() {
        let mut book = EthBook::default();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        book.obligations.insert(a, ob(1_000_000_000)); // one ether
        book.obligations.insert(b, ob(500_000_000));
        let cap = 3_000_000_000_000_000u128; // 0.003 ether
        let p = payouts_of(&book, &[a, b], cap).expect("both legs are owed");
        let released: u128 = [1_000_000_000u64, 500_000_000].iter().map(|x| eth_vault::wei_of_atoms(*x)).sum();
        let paid: u128 = p.iter().map(|x| x.wei).sum();
        assert!(paid + cap <= released, "the vault pays out at most what the burns released (payouts plus the refund cap)");
        assert_eq!(p[0].id, payout_id(&a));
        assert_ne!(payout_id(&a), payout_id(&b), "one id per burn");
        assert_eq!(payouts_of(&book, &[a, [9u8; 32]], cap), None, "⛔ a leg the book does not owe: nothing is signed");
        assert_eq!(payouts_of(&book, &[b], eth_vault::wei_of_atoms(500_000_000)), None, "⛔ a share above half its release");
        let mut bad = book.clone();
        bad.obligations.get_mut(&a).unwrap().redeem_to = "bc1qnotether".into();
        assert_eq!(payouts_of(&bad, &[a], cap), None, "⛔ an address that is not Ethereum's");
        // the one shape
        let r = Round { vault: 0, epoch: 0, chain_id: 1, legs: vec![a, b], refund_cap_wei: cap, sigs: vec![] };
        assert_eq!(Round::decode(&r.encode().unwrap()), Some(r.clone()));
        let unsorted = Round { legs: vec![b, a], ..r.clone() };
        assert_eq!(Round::decode(&unsorted.encode().unwrap()), None, "⛔ legs out of order (a burn could ride twice)");
        let empty = Round { legs: vec![], ..r.clone() };
        assert_eq!(Round::decode(&empty.encode().unwrap()), None, "⛔ an empty round");
        let wide = Round {
            legs: (0..=eth_vault::PAYOUTS_MAX as u16)
                .map(|i| {
                    let mut x = [0u8; 32];
                    x[..2].copy_from_slice(&i.to_be_bytes());
                    x
                })
                .collect(),
            ..r.clone()
        };
        assert_eq!(Round::decode(&wide.encode().unwrap()), None, "⛔ one leg past the batch bound");
        assert_ne!(Round { refund_cap_wei: cap + 1, ..r.clone() }.id(), r.id(), "the cap is part of what is signed");
        // F7's ceiling and the gas bound are constants of the vault's size, never of the bonded set
        assert_eq!(gas_bound(eth_vault::PAYOUTS_MAX, eth_vault::SIGNERS_MAX), 80_000 + 60_000 * 64 + 6_000 * 16);
        assert_eq!(refund_ceiling_wei(10, 1, 1, 1), 21 * u128::from(gas_bound(1, 1)) * u128::from(crate::btc_payout::FEE_CEIL_MULTIPLE));
    }
}
