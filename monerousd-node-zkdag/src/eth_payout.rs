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

/// ⭐ THE PAYOUTS A ROUND MEANS, FROM THIS CUSTODIAN'S OWN BOOK: for each leg, the id, the redeemer's address and the
/// release minus the leg's share of the refund cap. `None` when any leg is not in the book, an address does not parse, a
/// share is more than a `FEE_SHARE_MAX_DIVISOR`-th of its release, or a payout would be empty: a round this book does
/// not owe exactly is signed by nobody holding this book.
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
    /// when this node first held a passing round (the backup sender waits a slot past it)
    passing_since_ms: Option<u64>,
    sent: Option<[u8; 32]>,
}

fn book_path() -> PathBuf {
    // a per-node file in the node's state directory under the port this process serves (the Monero lane's rule, DB-341)
    crate::persist::state_dir().join(format!("eth-book-{}.bin", crate::persist::serving_port()))
}

/// The lane.
pub struct EthPayoutLane {
    book: EthBook,
    book_path: PathBuf,
    slots: BTreeMap<[u8; 32], Slot>,
    last_poll_ms: u64,
    /// B3-DEPLOY: when this node last sent a vault's deployment, by its address (one try a slot)
    deploy_sent_ms: BTreeMap<Address, u64>,
}

impl Default for EthPayoutLane {
    fn default() -> Self {
        Self::new()
    }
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
    let d = crate::bridge::node_own_bridge_secret()?;
    let k = eth_vault::custodian_signing_key(&d)?;
    let me = eth_vault::address_of_secret(&k)?;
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
        EthPayoutLane { book, book_path, slots: BTreeMap::new(), last_poll_ms: 0, deploy_sent_ms: BTreeMap::new() }
    }

    #[must_use]
    pub fn book(&self) -> &EthBook {
        &self.book
    }

    fn save(&self) {
        match postcard::to_allocvec(&self.book) {
            Ok(bytes) => {
                if let Err(e) = crate::keystore::write_key_file(&self.book_path, &bytes) {
                    eprintln!("[eth-payout] ⛔ the ether book was not written: {e}");
                }
            }
            Err(e) => eprintln!("[eth-payout] ⛔ the ether book did not encode: {e}"),
        }
    }

    /// A burn the chain owes in ether, opened by this custodian from the block that carried it (handed across by the
    /// Bitcoin lane, which opens every leg: `btc_payout::PayoutLane::take_foreign_obligations`).
    pub fn book_obligation(&mut self, node: &Node, nf: [u8; 32], release_atoms: u64, redeem_to: String, burn_height: u64, pay_after: u64) {
        if release_atoms == 0 || !node.peg().release_pending(&nf) || eth_vault::parse_address(&redeem_to).is_none() {
            return;
        }
        self.book.obligations.entry(nf).or_insert(EthObligation { release_atoms, redeem_to, burn_height, pay_after });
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

    /// ⭐ B3-SWEEP — at this node's slot, ONE permissionless `sweep` per vault of the minted deposits still waiting at their
    /// one-time addresses (at most `eth_vault::SWEEP_TAGS_MAX`), sent from this custodian's own account: it can only move ether
    /// into the vault, so it needs no signatures. A deposit leaves the book once its address is empty at the finalized block and
    /// its forwarder stands (swept for good: the forwarder refuses any later transfer).
    fn sweep_waiting(&mut self, rpc: &EthRpc) {
        let mut done = Vec::new();
        let mut by_vault: BTreeMap<Address, Vec<[u8; 32]>> = BTreeMap::new();
        for (tag, (vault, at)) in &self.book.deposits {
            let (Ok(bal), Ok(code)) = (rpc.balance_finalized(at), rpc.code_hash_finalized(at)) else { continue };
            if bal == 0 && code != eth_vault::keccak(&[]) {
                done.push(*tag);
            } else if bal > 0 {
                let v = by_vault.entry(*vault).or_default();
                if v.len() < eth_vault::SWEEP_TAGS_MAX {
                    v.push(*tag);
                }
            }
        }
        for tag in &done {
            self.book.deposits.remove(tag);
        }
        if !done.is_empty() {
            self.save();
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
            let Some(raw) = tx.sign(&key) else { continue };
            match rpc.send_raw(&raw) {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a count, never an address, tag or amount
                Ok(_) => eprintln!("[eth-payout] swept {} minted deposit(s) into the vault", tags.len()),
                Err(e) => eprintln!("[eth-payout] the Ethereum node did not take the sweep: {e}"),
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
        let Ok(gas) = rpc.estimate_gas(&me, Some(&eth_vault::CREATE2_PROXY), &data, 0) else { return };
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

    /// F1: owed, from a final block, past its pay-after.
    fn payable(&self, node: &Node, nf: &[u8; 32]) -> bool {
        self.book.obligations.get(nf).is_some_and(|ob| {
            node.peg().release_pending(nf) && ob.burn_height <= node.payout_final_height() && ob.pay_after <= node.payout_final_time_ms()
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

    /// ⭐ JUDGE A ROUND ON THIS NODE'S OWN BOOK, CHAIN AND SOURCE: the payouts and the digest it would sign, or `None`.
    fn judge(&self, r: &Round, node: &Node, rpc: &EthRpc) -> Option<(SignerSet, Address, Vec<Payout>, [u8; 32])> {
        let (vault, set, addr) = vault_of(node)?;
        if r.vault != vault {
            return None;
        }
        if rpc.chain_id().ok()? != r.chain_id {
            eprintln!("[eth-payout] ⛔ not signing: the round names another Ethereum chain than this node's source follows");
            return None;
        }
        // F2: the vault's code and signer set, read at the finalized block from this node's own source
        if rpc.code_hash_finalized(&addr).ok()? != eth_vault::VAULT_RUNTIME_CODE_HASH {
            eprintln!("[eth-payout] ⛔ not signing: the code at this key's vault address is not this release's vault");
            return None;
        }
        let state = rpc.vault_state(&addr).ok()?;
        if state.epoch != r.epoch || state.signer_set_hash != set.hash(state.epoch) {
            eprintln!("[eth-payout] ⛔ not signing: the vault's signer set is not the one this node's chain derives");
            return None;
        }
        // F1 and F4, leg by leg
        let id = r.id();
        for nf in &r.legs {
            if !self.payable(node, nf) || self.book.locks.get(nf).is_some_and(|l| *l != id) {
                return None;
            }
            if rpc.paid_finalized(&addr, &payout_id(nf)).ok()? {
                return None;
            }
        }
        // F7
        let (base, tip) = rpc.fees().ok()?;
        if r.refund_cap_wei > refund_ceiling_wei(base, tip, r.legs.len(), set.signers.len()) {
            eprintln!("[eth-payout] ⛔ not signing: the refund cap is above {}× this node's own fee reading (F7)", crate::btc_payout::FEE_CEIL_MULTIPLE);
            return None;
        }
        let payouts = payouts_of(&self.book, &r.legs, r.refund_cap_wei)?;
        let total: u128 = payouts.iter().map(|p| p.wei).sum::<u128>().checked_add(r.refund_cap_wei)?;
        if state.balance_wei.saturating_sub(state.owed_total_wei) < total {
            return None; // the vault cannot pay it yet (a deposit still at its one-time address is swept first)
        }
        let digest = eth_vault::pay_digest(r.chain_id, &addr, r.epoch, &payouts, &[], r.refund_cap_wei);
        Some((set, addr, payouts, digest))
    }

    /// Add this custodian's signature when it agrees and has not signed: `true` when the round changed.
    fn co_sign(&mut self, r: &mut Round, node: &Node, rpc: &EthRpc) -> bool {
        let Some((set, _addr, _payouts, digest)) = self.judge(r, node, rpc) else { return false };
        let Some((key, index)) = own_key(&set) else { return false };
        if r.sigs.iter().any(|s| s.index == index) {
            return false;
        }
        let Some((v, rr, ss)) = eth_vault::sign(&key, &digest) else { return false };
        let id = r.id();
        for nf in &r.legs {
            self.book.locks.insert(*nf, id);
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
        let Some((set, _addr, _payouts, digest)) = self.judge(&r, node, &rpc) else { return (false, Vec::new()) };
        // every signature it carries must be a good one for this digest (a junk signature is never relayed)
        if eth_vault::signed_weight(&digest, &set, &r.contract_sigs()).is_none() {
            return (false, Vec::new());
        }
        let id = r.id();
        let held = self.slots.get(&id).map_or(0, |s| s.round.sigs.len());
        self.co_sign(&mut r, node, &rpc);
        let slot = self.slots.entry(id).or_insert(Slot { round: r.clone(), passing_since_ms: None, sent: None });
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
        let Some(rpc) = EthRpc::from_env() else { return out };
        self.settle(node, &rpc);
        if Self::am_proposer(node) {
            self.deploy_if_missing(node, &rpc, now_ms);
        }
        if Self::am_proposer(node) && !self.book.deposits.is_empty() {
            self.sweep_waiting(&rpc);
        }
        if Self::am_proposer(node) {
            if let Some(r) = self.propose(node, &rpc) {
                let id = r.id();
                self.slots.entry(id).or_insert(Slot { round: r.clone(), passing_since_ms: None, sent: None });
                out.extend(Self::wire(&r));
            }
        }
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

    /// This node's turn: one round of the payable burns not already in flight, signed by this node first.
    fn propose(&mut self, node: &Node, rpc: &EthRpc) -> Option<Round> {
        let (vault, set, addr) = vault_of(node)?;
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
        let state = rpc.vault_state(&addr).ok()?;
        let (base, tip) = rpc.fees().ok()?;
        // half the signers' ceiling: room for the fee to move between this reading and theirs
        let cap = refund_ceiling_wei(base, tip, legs.len(), set.signers.len()) / 2;
        let mut r = Round { vault, epoch: state.epoch, chain_id: rpc.chain_id().ok()?, legs, refund_cap_wei: cap, sigs: Vec::new() };
        self.co_sign(&mut r, node, rpc).then_some(r)
    }

    /// Send `pay` for a round whose signatures pass: the proposer at once, any other signer a slot later (a second send
    /// of the same round is refused by the vault's `paid` set and costs only its sender's gas).
    fn send_if_passing(&mut self, id: &[u8; 32], node: &Node, rpc: &EthRpc, now_ms: u64) {
        let Some(slot) = self.slots.get(id) else { return };
        if slot.sent.is_some() {
            return;
        }
        let r = slot.round.clone();
        let Some((set, addr, payouts, digest)) = self.judge(&r, node, rpc) else { return };
        if !eth_vault::passes(&digest, &set, &r.contract_sigs()) {
            return;
        }
        let Some(slot) = self.slots.get_mut(id) else { return };
        let since = *slot.passing_since_ms.get_or_insert(now_ms);
        if !Self::am_proposer(node) && now_ms.saturating_sub(since) < crate::btc_payout::PROPOSER_SLOT_MS {
            return;
        }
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
        let Some(raw) = tx.sign(&key) else { return };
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

    /// F5: a round whose every id the vault shows PAID at the finalized block is released, by this node's own reading.
    fn settle(&mut self, node: &mut Node, rpc: &EthRpc) {
        let Some((_, _, addr)) = vault_of(node) else { return };
        let Some(coin) = crate::bridge_assets::by_ticker("ETH") else { return };
        let ids: Vec<[u8; 32]> = self.slots.keys().copied().collect();
        let mut moved = false;
        for id in ids {
            let Some(slot) = self.slots.get(&id) else { continue };
            let legs = slot.round.legs.clone();
            let all_paid = legs.iter().all(|nf| rpc.paid_finalized(&addr, &payout_id(nf)).unwrap_or(false));
            let none_owed = legs.iter().all(|nf| !node.peg().release_pending(nf));
            if all_paid {
                let ledger = node.ledger_here(coin.coin_ledger);
                node.queue_own_release(ledger, id, legs.clone(), Vec::new());
                for nf in &legs {
                    // CACHE-ONLY: a release this node's own source watched Ethereum make final; the burn applied long before
                    let _ = node.settle_reserve_release_observed(nf);
                    self.book.obligations.remove(nf);
                    self.book.locks.remove(nf);
                }
                eprintln!("[eth-payout] ⭐ SETTLED — a payout round is paid at Ethereum's finalized block");
                self.slots.remove(&id);
                moved = true;
            } else if none_owed {
                self.slots.remove(&id);
            }
        }
        // a burn the chain shows settled (burned, no longer pending) leaves the book (DB-125: never on a transient)
        let settled: Vec<[u8; 32]> = self.book.obligations.keys().filter(|nf| node.peg().is_burned(nf) && !node.peg().release_pending(nf)).copied().collect();
        for nf in settled {
            self.book.obligations.remove(&nf);
            self.book.locks.remove(&nf);
            moved = true;
        }
        if moved {
            self.save();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
