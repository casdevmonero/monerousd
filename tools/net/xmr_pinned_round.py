#!/usr/bin/env python3
"""A-F366..A-F371 (lane claude-bridge, 2026-12-15) — isolated proof that a Monero cash-out round of several custodians pays its
burns once and finishes: whoever signs, restarts, withholds, goes offline, forges a build or loses a relay.

A round's id names its set, proposer and legs, never its transaction set (`round_id`), and F4 locks a leg to an id. A Monero set
never expires and the member that completes it relays it at once. A-F366: every set of a cash-out round spends one irreducible
set of pinned outputs, kept beside the book, so at most one lands. A-F367: a member admits a later build only from the round's
proposer, naming its outputs; it checks them against its own wallet and its own record of the round, and signs with every other
output held back (Monero refuses a set spending a frozen output: M5). A-F368: any member holding a complete set relays it.
A-F369: every member keeps a complete set, so a restart settles it. A-F370: the signing order passes a member that does not sign.
A-F371: a slot is born on the poll clock.

Extracted from the revision, byte for byte: xmr_payout.rs `PayoutMsg` (its serde derives kept), `PayoutMsg::id`, `round_id`,
`round_bytes`, `round_from`, `complete`, `supersedes`, `XmrPin`, `PinNow`, `pins_from` and its earlier-shape types, the constants,
`Build`, the whole `on_payout`, `propose_round`, `payable_legs`, `pick_inputs`, `pin_now`, `round_inputs`, `keep_round` (or
`keep_pin`), `watch_pin`, `watch_pins`, `pin_dead`, `hold_back`, `let_go`, `inputs_ok`, `signing_rank` (or `next_signer`),
`rebuild_wait_ms`, `sign_held`, `sign_waiting`, `relay_complete`, `broadcast`, `save_pins`; `verify`'s tail from its member
count on; `tick`'s pin and slot prune, its pin watch, its stale rebuild, its relay and signing calls, its re-send and its whole
proposer pass from the rebuild pick on; `settle`'s gate; `new`'s pin load and slot restore. chain_object.rs `decode_exact`;
xmr_rpc.rs `HeldOutput`, `held_outputs_from`, `field_u64`, `field_str`; xmr_custody.rs `threshold`, `set_id`; xmr_watch.rs
`XMR_SPEND_LOCK_BLOCKS`; keystore.rs `read_key_file_with`, `write_key_file_with`, `locked` (the unsealed path, writing real files
in the run's folder); the whole `verify`, `settle` and `fee_ok`, `XMR_FEE_CEIL_MULTIPLE` and its source, `XmrBook::settle_deposit_legs`,
`RoundOut`; release_confirm_tx.rs `release_statement`, `ReleaseSig`, `ReleaseConfirmTx`; node.rs `queue_own_release`,
`own_release_sig`, `release_sig_ingest`, `release_ready_to_frame`, `apply_release_confirm`; peg.rs `PegLedger::release_pending`,
`release_confirm`, `burn_signed`, `is_burned`, `deposit_minted`, `ledger_vault`; and 865e2c75e's `PayoutMsg` and `XmrPin` (the earlier version's shapes, for the wire and the pin file).
A piece a revision lacks reads as absent.
SIMULATED: the Monero chain and wallets (coin selection takes the unspent, unlocked, unfrozen outputs in an order that turns at
every build; a fee of 2 comes out of the payments, shared evenly, and the daemon estimates one piconero a byte; a set carries its signers, its hashes come with its k-th signature, a wallet signs a set once and never one
spending an output it holds frozen, a set lands only while its inputs are unspent), the mesh (every member hears every message
but those a scenario drops; a node relays what it finds fresh; a restart clears slots and keeps the book and files), the node
(its owed book is a peg ledger holding only the owed sets; one vault; equal-weight two-thirds tally; ML-DSA as a keyed hash;
every node folds a framed release at once, as a block would carry it), the sweep and rebalance rounds (out of scope), `hold_unminted` (no deposit),
the signatures (a key is its member's id).

Claims:
  P1  three members: P's set completed and relayed by A (A's broadcast lost, A restarts): an hour of polls never pays twice
  P2  four members: D completes a set and withholds it, A restarts, D forgets and signs the round again: each burn paid once
  P3  one custodian relays a round and restarts: not paid again, the round back in flight with its transactions
  P4  another transaction spends the pinned output (a member's complete set of it can never land): no set from other outputs
      before that spend is final; after it the round is built again from other outputs and each burn is paid once
  P5  pin_now reads Intact, Wait and Gone as the rule says
  P6  a proposer that restarts mid-round (every message lost): the set that lands spends the round's first outputs; paid once
  P7  pick_inputs over 3000 random wallets: only spendable tagged outputs no other round holds, covering and irreducible
  P8  with every other output held back, a build in any order spends exactly the pinned outputs
  P9  a pin stays while one of its legs is locked to its round and leaves with the last lock
  P10 a burn locked to a round this node holds no slot for is not payable; an unlocked owed burn is
  P11 a member whose wallet refuses to sign keeps its lock
  P12 a stale own proposal is dropped and its locks stay
  P13 the wallet answer's parser: an output whose answer carries no `unlocked` reads locked (Codex review of 9f4afd13a)
  P14 a member's slot whose legs no longer lock to it leaves at its next poll
  P15 a round that landed, whose change this wallet does not show: its outputs never read gone, it is not built again, paid once
  C1  control: a set refused for stale state is built again and the burns are paid once
  N1  A-F367: four members, one down, two holding different partial sets of P's build: P's first rebuild is admitted over both;
      paid once
  N2  A-F367: a build naming another output, which covers the round alone, while the round's still stand is refused by every
      member holding the round
  N3  A-F367: a co-signer's set of a build its proposer never announced is refused by a member holding the round, by one holding
      nothing, by the proposer after its stale drop, and by a relay
  N4  A-F367: a set whose message names the round's outputs but which spends another is not signed (M5), and nothing stays held
  N5  A-F368: the last signer's relay fails and it goes down: another holder relays the complete set; paid once; settle's gate admits
  N6  A-F369: the member that relayed restarts before anyone heard: its slot is back complete and settles, and P's after its poll
  N7  A-F370: the first member in the order is down: the others sign past it; paid once within one skip and a poll
  N8  A-F371: a slot written on receipt is born on the poll clock (a custodian and a relay)
  N9  A-F367: a member down while P announced and A signed admits the round's co-signed set once P re-sends the announcement;
      paid within six polls of it coming up, well inside P's rebuild wait
  F1  fees: three members pay two burns with a fee of 2 out of the payments: each address receives what it is owed less its
      share, the round's change (its outputs less what it owes) comes back to custody in its transaction, and custody falls by
      exactly what the round owes
  F2  fees: a set whose fee is paid on top of the payments, and a set whose fee passes the ceiling over this node's own
      estimate, are signed by no member and never land; the same round with its fee out of the payments lands
  R1  resumed settlement: every member restarts after the round landed; its signers (at least the threshold the chain's release
      needs) read its complete set back from real files, and once it is Monero-final each releases the round's burns exactly
      once, every slot and record leaves, and later polls release nothing (no member twice)
  T1  A-F373: a complete set whose last signer marks it submitted and names an earlier payout's transaction id: no member
      releases the round before its own outputs leave, though that id is ten deep; the members relay the set themselves, it
      lands, and each releases once
  T2  A-F373: an announcement of another round naming an output a recorded round holds is refused by a member holding it
  T3  A-F373: a round whose outputs cover it exactly (no change) releases only once the one transaction its set names is ten
      deep, then once at each member
  T4  A-F373: P and A hold a round's complete set, unrelayed; another transaction spends its outputs and is ten deep: no member
      releases the round
  T5  A-F373: an earlier payout, ten deep, left an output of exactly the round's change while the round's outputs stand: no
      member releases; relayed, landed and ten deep, each releases once
  R2  A-F375/A-F376: P and A settle a landed round, queue their releases and keep them in their node's file (the real
      `queue_own_release`); both restart before the chain folds it, each lane new from its own files (the book through the real
      `save` and `new`'s load) and each node's kept release read back from its file (the real `release_kept_load`), the queued
      releases lost. Their block windows hand both burns to the real intake (`book_obligation`) again, which books neither, and
      neither pays them (`payable_legs` reads `Node::payout_owed_here`, the legs in its book and unlocked); B, down all along and
      owing both, comes up and proposes them, and the restarted custodians, holding the legs, refuse it (`verify` reads the same
      decider): no second transaction, one payment per
      burn, each recipient credited once, the chain folds the release once from the kept releases signed again, the fold marks
      them (`release_folded_here`) and the next pass empties the file
  R3  A-F375 SAFE-FALLBACK: P's kept file is there and unreadable at its restart (A's is read): P pays and signs nothing
      (`release_kept_unread`), neither books the burns its block window hands over again, B's later round of them is refused,
      and P's file is left as it was for its operator, a release P queues meanwhile included
  R4  A-F375: P restarts from a checkpoint older than its kept file (the burns not applied there) and keeps its record, so when
      the burns apply again its intake books neither and it pays neither; A's checkpoint is at its file's tip, so a record
      whose burns that checkpoint owes no more was folded and leaves
  H1  A-F374: an earlier final payout left an output of exactly the round's change; the round's set waits in the daemon's pool
      (its relayer reads its outputs spent): at each of twelve blocks nobody releases, nothing folds, both nodes owe both burns and
      no recipient is paid; the pool drops it, the members relay it again, it lands; at each depth one to nine nobody releases,
      nothing folds, both burns are owed while the recipients hold their payments; ten deep each releases once, the chain folds
      once and no node owes them
  H2  A-F374: a round with no change lands while its set names an earlier final payout: at each depth one to nine, as H1; ten
      deep each finds it among the wallet's own sends and releases once
  H3  A-F374: an earlier final payout took exactly what the round owes, and the round's set names it: at each depth one to nine,
      as H1; ten deep each releases once (the spend tags decide, the sum alone does not)
  V1  a member that did not relay sees the round only once it holds the inputs' whole spend tags: P relays and goes down; A and
      B, holding only their partial tags, read the inputs unspent; ten deep (A proposing), neither releases, the chain folds
      nothing, both burns stay owed and nothing is paid twice; once they exchange state each releases once and the chain folds once
  L1  the release at the chain: three custodians pay owed 40 and 25; under Monero's final depth the chain folds nothing and every
      node owes both burns; ten deep, the gathered release folds once, no node owes either burn, and at that moment the two
      addresses hold 39 and 24; the framed release folded again is a replay on every node; a stranger's signature is not
      gathered; one custodian's signature frames nothing, two of three do
  W1  wire: an earlier version's bytes read as a first build naming no outputs, which encodes to the same bytes; a later build with
      outputs round-trips and keeps the round's id; the earlier version's decoder drops it
  W2  the pin file 865e2c75e wrote reads back with every round; this version's file round-trips

    python3 -I -B xmr_pinned_round.py <rev|WORK> --peer-settlement
      R5 only. Two wallets finish a payment. A third custodian observes the release
      without participating in the payment. It retains a separate unpaid leg on disk.
      The fold journal and its clock are simulated. The book files are real.
    python3 -I -B xmr_pinned_round.py <rev|WORK> ['old=>>new' sabotages, '|||' between]

Exit 1 on any failed claim.
"""
import hashlib
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import floor_witness as fw  # noqa: E402

NODE = 'monerousd-node-zkdag/src/'
WAS_REV = '865e2c75e'

PRELUDE = r'''
#![allow(dead_code, unused_imports, unused_variables, unused_mut, unused_assignments, unreachable_code, unused_must_use, clippy::all)]
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use serde::{Deserialize, Serialize};

pub mod chain_object {
//DECODE
}
pub mod xmr_watch {
//SPENDLOCK
}
pub mod xmr_rpc {
//RPC
}
pub mod pqauth {
    /// SIMULATED: a member's public key is its id
    pub fn pubkey_id(pk: &[u8]) -> [u8; 32] {
        let mut id = [0u8; 32];
        let n = pk.len().min(32);
        id[..n].copy_from_slice(&pk[..n]);
        id
    }
    pub fn node_statement(domain: &[u8]) -> Vec<u8> { domain.to_vec() }
    /// SIMULATED ML-DSA: a member's secret key is its id; a signature is a hash of the key and the message, checked against the
    /// public key (the same id)
    pub fn ml_dsa_sign(msg: &[u8], sk: &[u8]) -> Option<Vec<u8>> {
        let mut h = blake3::Hasher::new();
        h.update(sk);
        h.update(msg);
        Some(h.finalize().as_bytes().to_vec())
    }
    pub trait PqVerifier { fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool; }
    pub struct SimVerifier;
    impl PqVerifier for SimVerifier { fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool { ml_dsa_sign(msg, pk).as_deref() == Some(sig) } }
}
pub mod params {
    pub fn canon_live() -> bool { true } // the network upgrade: releases are chain objects
//DAGW
}
pub mod eth_watch { pub fn retire_deposit_id(_d: &[u8; 32]) {} }
pub mod sol_watch { pub fn retire_deposit_id(_d: &[u8; 32]) {} }
pub mod psm {
//MINTATT
}
pub mod bridge_credit_tx {
//MAXCRED
}
pub mod release_confirm_tx {
    use serde::{Deserialize, Serialize};
//RCT
}
pub mod keystore {
    // the real unsealed path (no passphrase configured): atomic writes to real files in this run's own folder
    fn is_sealed(_b: &[u8]) -> bool { false }
    fn note_unsealed_once() {}
    fn open_at(_p: &[u8], _b: &[u8]) -> Result<Vec<u8>, ()> { Err(()) }
    fn seal_at(_p: &[u8], _b: &[u8]) -> Result<Vec<u8>, ()> { Err(()) }
//KEYSTORE
    pub fn read_key_file(path: &std::path::Path) -> std::io::Result<Vec<u8>> { read_key_file_with(path, None) }
    pub fn write_key_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> { write_key_file_with(path, bytes, None) }
}
pub mod peg {
//COINXMR
    use std::collections::HashSet;
    use crate::pqauth::PqVerifier;
    use crate::psm::MintAttestor;
//VLBIT
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PegOutcome { InsufficientThreshold, Replay, ConfidentialRedeemed }
    /// SIMULATED: the bonded set as one vault of equal-weight members (the chain's is bond-weighted, per vault)
    pub trait BondQuorum { fn has_vault(&self, v: u32) -> bool; fn own_signers_needed(&self, v: u32) -> bool; fn vault(&self, v: u32) -> Option<(Members, u32)>; fn members(&self) -> &[[u8; 32]]; }
    #[derive(Clone, Default)]
    pub struct Members(pub Vec<[u8; 32]>);
    impl BondQuorum for Members {
        fn has_vault(&self, v: u32) -> bool { v == 0 }
        fn own_signers_needed(&self, _v: u32) -> bool { false }
        fn vault(&self, _v: u32) -> Option<(Members, u32)> { Some((self.clone(), 0)) }
        fn members(&self) -> &[[u8; 32]] { &self.0 }
    }
    /// SIMULATED tally: two thirds of the vault's members by count, each signature verified
    pub fn threshold_ok(quorum: &dyn BondQuorum, verifier: &dyn PqVerifier, msg: &[u8], attestors: &[MintAttestor]) -> bool {
        let m = quorum.members();
        let mut seen = std::collections::BTreeSet::new();
        for a in attestors {
            let id = crate::pqauth::pubkey_id(&a.pubkey);
            if m.contains(&id) && verifier.verify(&a.pubkey, msg, &a.sig) {
                seen.insert(id);
            }
        }
        !m.is_empty() && 3 * seen.len() >= 2 * m.len()
    }
    /// SIMULATED: the ledger's owed book only (the real ledger holds far more); its methods below are the real ones
    #[derive(Clone, Default)]
    pub struct PegLedger { pub spent_burns: HashSet<[u8; 32]>, pub released: HashSet<[u8; 32]>, pub confidential_deposit_ids: HashSet<[u8; 32]>, pub applied_ids: Vec<([u8; 32], u8)> }
    impl PegLedger {
//PEGM
    }
}
pub mod btc_payout {
//BTCFEE
}
pub mod btc_tx {
    pub fn unhex(s: &str) -> Option<Vec<u8>> { (s.len() % 2 == 0).then(|| (0..s.len()).step_by(2).filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()) }
}
pub mod bridge {
    pub fn xmr_net_byte() -> u8 { 18 }
    pub fn xmr_address_net(_a: &str) -> Option<u8> { Some(18) }
}
use xmr_rpc::HeldOutput;
/// SIMULATED: the node's own Monero daemon, for the fee estimate (one piconero a byte)
/// SIMULATED: the daemon every custodian follows, over this scenario's chain (its pool too)
pub struct DaemonRpc { chain: Rc<RefCell<Chain>> }
impl DaemonRpc {
    pub fn from_env() -> Option<Self> { CUR.with(|c| c.borrow().clone()).map(|chain| DaemonRpc { chain }) }
    pub fn fee_per_byte(&self) -> Result<u64, String> { Ok(1) }
    pub fn height(&self) -> Result<u64, String> { Ok(self.chain.borrow().height) }
    pub fn tx_spend_tags(&self, txid: &str) -> Result<Option<(Vec<String>, Option<u64>)>, String> {
        let c = self.chain.borrow();
        if let Some((_, ins)) = c.log.iter().find(|(x, _)| x == txid) {
            return Ok(Some((ins.clone(), c.landed.get(txid).copied())));
        }
        Ok(c.pool.get(txid).map(|p| (p.0.clone(), None)))
    }
}

//THRESH
//SETID
//POLLS
//LEGSMAX
//GONE
//CONSTS
const XMR_PAYOUT_POLL_MS: u64 = 10_000; // SIMULATED (the node's poll)
//FEECEIL
//ROUNDOUT

//MSG
//ID
}
impl PayoutMsg {
    fn statement(&self) -> Vec<u8> { Vec::new() } // SIMULATED: the signatures
}
//ROUNDID
//WIRE
//UNIXNOW
//BUILD
//PINTYPE
//PINSFROM
//PINNOW_ENUM
fn h32(d: &[u8; 32]) -> String { format!("{:02x}", d[0]) } // SIMULATED: the log's short id
/// SIMULATED: a member's signature is its id as its key
fn signed_by_member(node: &Node, from: &[u8; 32], pk: &[u8], _sig: &[u8], _st: &[u8]) -> bool {
    pqauth::pubkey_id(pk) == *from && node.members.contains(from)
}

/// the earlier version's shapes (865e2c75e, extracted)
pub mod was {
    use serde::{Deserialize, Serialize};
//WAS
}

/// SIMULATED: one Monero chain every member's wallet reads
#[derive(Default)]
pub struct Chain {
    /// (spend tag, amount, height, the transaction it came in)
    pub outs: Vec<(String, u64, u64, String)>,
    /// piconero each address received, and each transaction's fee
    pub recv: BTreeMap<String, u64>,
    pub fees: BTreeMap<String, u64>,
    pub spent: BTreeSet<String>,
    pub height: u64,
    pub paid: BTreeMap<String, u32>,
    pub txs: u32,
    pub landed: BTreeMap<String, u64>,
    pub log: Vec<(String, Vec<String>)>,
    pub nonce: u32,
    /// a landed transaction's change is not shown to the wallets (P15)
    pub no_change: bool,
    /// every set built before this build number is stale: the members' multisig state moved past it (N1)
    pub stale_below: u32,
    pub pool: BTreeMap<String, (Vec<String>, Vec<(String, u64)>, u64)>,
    pub hold: bool,
}
impl Chain {
    pub fn add(&mut self, amount: u64) -> String {
        let tx = format!("in{}", self.outs.len());
        self.add_in(amount, &tx)
    }
    pub fn add_in(&mut self, amount: u64, tx: &str) -> String {
        let id = format!("o{}", self.outs.len());
        self.outs.push((id.clone(), amount, self.height, tx.to_string()));
        id
    }
    /// a transaction lands only while every input is unspent and it is not on the chain already: inputs spent, payments
    /// made, the fee burned, the change (inputs less payments and fee) back to custody in this transaction
    pub fn land(&mut self, txid: &str, inputs: &[String], dests: &[(String, u64)], fee: u64) -> Result<(), String> {
        if self.landed.contains_key(txid) {
            return Err("the transaction is on the chain already".into());
        }
        if inputs.is_empty() || inputs.iter().any(|i| self.spent.contains(i) || !self.outs.iter().any(|o| &o.0 == i) || self.pool.iter().any(|(x, p)| x != txid && p.0.contains(i))) {
            return Err("an input is spent".into());
        }
        self.pool.remove(txid);
        let total_in: u64 = inputs.iter().map(|i| self.outs.iter().find(|o| &o.0 == i).map_or(0, |o| o.1)).sum();
        let total_out: u64 = dests.iter().map(|d| d.1).sum::<u64>() + fee;
        if total_in < total_out {
            return Err("short".into());
        }
        for i in inputs {
            self.spent.insert(i.clone());
        }
        for (a, v) in dests {
            *self.paid.entry(a.clone()).or_default() += 1;
            *self.recv.entry(a.clone()).or_default() += v;
        }
        self.fees.insert(txid.to_string(), fee);
        if total_in > total_out && !self.no_change {
            self.add_in(total_in - total_out, txid);
        }
        self.landed.insert(txid.to_string(), self.height);
        self.log.push((txid.to_string(), inputs.to_vec()));
        Ok(())
    }
    /// another transaction (not a round's set)
    pub fn submit(&mut self, inputs: &[String], dests: &[(String, u64)]) -> Result<String, String> {
        let t = format!("tx{}", self.txs + 1);
        self.land(&t, inputs, dests, 0)?;
        self.txs += 1;
        Ok(t)
    }
}
fn encode(ins: &[String], dests: &[(String, u64)], nonce: u32, sigs: &[u8], fee: u64) -> String {
    let d: Vec<String> = dests.iter().map(|(a, v)| format!("{a}={v}")).collect();
    let s: Vec<String> = sigs.iter().map(|s| s.to_string()).collect();
    format!("{}|{}|{}|{}|{}", ins.join(","), d.join(","), nonce, s.join(","), fee)
}
fn decode(txset: &str) -> (Vec<String>, Vec<(String, u64)>, u32, Vec<u8>, u64) {
    let p: Vec<&str> = txset.split('|').collect();
    let get = |i: usize| p.get(i).copied().unwrap_or("");
    let ins = get(0).split(',').filter(|s| !s.is_empty()).map(str::to_string).collect();
    let dests = get(1).split(',').filter(|s| !s.is_empty()).filter_map(|q| q.split_once('=').map(|(a, v)| (a.to_string(), v.parse().unwrap_or(0)))).collect();
    let sigs = get(3).split(',').filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect();
    (ins, dests, get(2).parse().unwrap_or(0), sigs, get(4).parse().unwrap_or(0))
}
/// SIMULATED fee: the wallet's fee comes out of the payments (`subtract_fee_from_outputs`), shared evenly, the remainder from
/// the first; with `on_top` it is paid on top instead (a set every member must refuse)
fn after_fee(dests: &[(String, u64)], fee: u64, on_top: bool) -> Vec<(String, u64)> {
    if on_top || dests.is_empty() {
        return dests.to_vec();
    }
    let n = dests.len() as u64;
    dests.iter().enumerate().map(|(i, (a, v))| (a.clone(), v - fee / n - if i == 0 { fee % n } else { 0 })).collect()
}

/// SIMULATED: a member's wallet over the shared chain, with its own freezes
pub struct WalletRpc {
    pub chain: Rc<RefCell<Chain>>,
    pub frozen: RefCell<BTreeSet<String>>,
    pub turn: Cell<usize>,
    pub stale: Cell<bool>,
    pub me: u8,
    pub k: usize,
    pub fail_submit: Cell<u32>,
    /// the fee this wallet's builds carry, and whether it is paid on top of the payments
    pub fee: Cell<u64>,
    pub fee_on_top: Cell<bool>,
    /// the outputs whose whole spend tag this wallet does not hold yet (real Monero: a multisig wallet holds only its own partial
    /// one until it imports another member's state, `wallet2::import_multisig`, which then rescans from the output's block). Such an
    /// output reads unspent here and its spend is no transaction this wallet sent, until the import; the wallet that relays a set
    /// marks its inputs spent at once (`wallet2::commit_tx`)
    pub blind: RefCell<BTreeSet<String>>,
    /// the inputs of sets this wallet relayed that wait in the daemon's pool: read spent here while they wait
    pub pending: RefCell<BTreeSet<String>>,
}
impl WalletRpc {
    pub fn new(chain: Rc<RefCell<Chain>>, me: u8, k: usize) -> Self {
        WalletRpc { chain, frozen: RefCell::new(BTreeSet::new()), turn: Cell::new(0), stale: Cell::new(false), me, k, fail_submit: Cell::new(0), fee: Cell::new(2), fee_on_top: Cell::new(false), blind: RefCell::new(BTreeSet::new()), pending: RefCell::new(BTreeSet::new()) }
    }
    pub fn balance(&self) -> Result<(u64, u64, bool), String> { Ok((0, 0, false)) }
    pub fn address(&self) -> Result<String, String> { Ok("main".into()) }
    pub fn held_outputs(&self) -> Result<Vec<HeldOutput>, String> {
        let c = self.chain.borrow();
        let f = self.frozen.borrow();
        let blind = self.blind.borrow();
        let pending = self.pending.borrow();
        let waiting = |id: &String| pending.contains(id) && c.pool.values().any(|p| p.0.contains(id));
        Ok(c.outs.iter().map(|(id, amt, h, tx)| HeldOutput { tx_hash: tx.clone(), amount: *amt, spent: (c.spent.contains(id) && !blind.contains(id)) || waiting(id), out_id: Some(id.clone()), frozen: f.contains(id), unlocked: c.height >= h + 10 }).collect())
    }
    pub fn set_frozen(&self, id: &str, f: bool) -> Result<(), String> {
        if f { self.frozen.borrow_mut().insert(id.to_string()); } else { self.frozen.borrow_mut().remove(id); }
        Ok(())
    }
    /// coin selection: the unspent, unlocked outputs this wallet does not hold frozen, in an order that turns at every build
    pub fn select(&self, dests: &[(String, u64)]) -> Result<Vec<String>, String> {
        let need: u64 = dests.iter().map(|d| d.1).sum::<u64>() + if self.fee_on_top.get() { self.fee.get() } else { 0 };
        let c = self.chain.borrow();
        let f = self.frozen.borrow();
        let blind = self.blind.borrow();
        let mut free: Vec<(String, u64)> = c.outs.iter().filter(|(id, _, h, _)| !c.spent.contains(id) && !f.contains(id) && !blind.contains(id) && !c.pool.values().any(|p| p.0.contains(id)) && c.height >= h + 10).map(|(id, v, _, _)| (id.clone(), *v)).collect();
        if !free.is_empty() {
            let r = self.turn.get() % free.len();
            free.rotate_left(r);
        }
        self.turn.set(self.turn.get() + 1);
        let (mut sum, mut out) = (0u64, Vec::new());
        for (id, v) in free {
            if sum >= need { break; }
            sum += v;
            out.push(id);
        }
        if sum < need { return Err("not enough unlocked money".into()); }
        Ok(out)
    }
    /// the builder's own signature rides the set it builds (real Monero)
    pub fn transfer_multisig(&self, dests: &[(String, u64)]) -> Result<String, String> {
        let ins = self.select(dests)?;
        let mut c = self.chain.borrow_mut();
        c.nonce += 1;
        Ok(encode(&ins, &after_fee(dests, self.fee.get(), self.fee_on_top.get()), c.nonce, &[self.me], self.fee.get()))
    }
    pub fn transfer_relay(&self, dests: &[(String, u64)]) -> Result<String, String> {
        let ins = self.select(dests)?;
        let mut c = self.chain.borrow_mut();
        let t = format!("tx{}", c.txs + 1);
        c.land(&t, &ins, &after_fee(dests, self.fee.get(), false), self.fee.get())?;
        c.txs += 1;
        Ok(t)
    }
    pub fn describe_multisig(&self, txset: &str) -> Result<(Vec<xmr_rpc::Recipient>, u64), String> {
        let (ins, dests, _, _, fee) = decode(txset);
        if ins.is_empty() {
            return Err("not a transaction set".into());
        }
        Ok((dests.into_iter().map(|(address, amount)| xmr_rpc::Recipient { address, amount }).collect(), fee))
    }
    /// a transaction this wallet sent (it spent custody outputs): (its fee, its confirmations)
    pub fn sent_fee(&self, txid: &str) -> Result<Option<(u64, u64)>, String> {
        let c = self.chain.borrow();
        let blind = self.blind.borrow();
        if c.log.iter().any(|(t, ins)| t == txid && ins.iter().any(|i| blind.contains(i))) {
            return Ok(None); // a spend of outputs whose tags this wallet lacks: not one it sent, as far as it can tell
        }
        Ok(c.landed.get(txid).map(|h| (c.fees.get(txid).copied().unwrap_or(0), c.height.saturating_sub(*h))))
    }
    pub fn transfer_fee(&self, _txid: &str) -> Result<Option<(u64, u64, u64, bool)>, String> { Ok(None) }
    /// a mined transaction that spent this wallet's outputs, as Monero records it: (its inputs less its outputs to this wallet less
    /// the fee, the fee); none for one whose inputs' whole spend tags this wallet lacks
    pub fn sent_amount(&self, txid: &str) -> Result<Option<(u64, u64)>, String> {
        let c = self.chain.borrow();
        let blind = self.blind.borrow();
        let Some((_, ins)) = c.log.iter().find(|(x, _)| x == txid) else { return Ok(None) };
        if ins.is_empty() || !c.landed.contains_key(txid) || ins.iter().any(|i| blind.contains(i)) {
            return Ok(None);
        }
        let spent: u64 = ins.iter().filter_map(|i| c.outs.iter().find(|o| &o.0 == i).map(|o| o.1)).sum();
        let received: u64 = c.outs.iter().filter(|o| o.3 == txid).map(|o| o.1).sum();
        let fee = c.fees.get(txid).copied().unwrap_or(0);
        Ok(Some((spent.saturating_sub(received).saturating_sub(fee), fee)))
    }
    /// the transactions in blocks from `min_height` that spent this wallet's outputs, as far as it holds their spend tags
    pub fn sent_since(&self, min_height: u64) -> Result<Vec<String>, String> {
        let c = self.chain.borrow();
        let blind = self.blind.borrow();
        Ok(c.log.iter().filter(|(x, ins)| c.landed.get(x).is_some_and(|h| *h >= min_height) && !ins.is_empty() && !ins.iter().any(|i| blind.contains(i))).map(|(x, _)| x.clone()).collect())
    }
    pub fn sweep_to(&self, _d: &str, _relay: bool) -> Result<String, String> { Err("no sweep here".into()) }
    pub fn sign_multisig(&self, txset: &str) -> Result<(String, Vec<String>), String> {
        let (ins, dests, n, mut sigs, fee) = decode(txset);
        if self.stale.get() || n < self.chain.borrow().stale_below {
            return Err("This signature was made with stale data".into());
        }
        if sigs.contains(&self.me) {
            return Err("this wallet signed the set already".into());
        }
        if ins.iter().any(|i| self.frozen.borrow().contains(i)) {
            return Err("the set spends an output this wallet holds frozen".into());
        }
        sigs.push(self.me);
        let hashes = if sigs.len() >= self.k { vec![format!("x{n}")] } else { Vec::new() };
        Ok((encode(&ins, &dests, n, &sigs, fee), hashes))
    }
    pub fn submit_multisig(&self, txset: &str) -> Result<Vec<String>, String> {
        let (ins, dests, n, sigs, fee) = decode(txset);
        if sigs.len() < self.k {
            return Err("the set is not fully signed".into());
        }
        if self.fail_submit.get() > 0 {
            self.fail_submit.set(self.fail_submit.get() - 1);
            return Err("the daemon refused the relay".into());
        }
        let t = format!("x{n}");
        if self.chain.borrow().hold {
            // the daemon keeps it in its pool: the relaying wallet reads its inputs spent at once (`wallet2::commit_tx`)
            let mut c = self.chain.borrow_mut();
            if ins.iter().any(|i| c.spent.contains(i) || c.pool.values().any(|p| p.0.contains(i))) {
                return Err("an input is spent".into());
            }
            c.pool.insert(t.clone(), (ins.clone(), dests.clone(), fee));
            self.pending.borrow_mut().extend(ins.iter().cloned());
            return Ok(vec![t]);
        }
        self.chain.borrow_mut().land(&t, &ins, &dests, fee)?;
        self.blind.borrow_mut().retain(|o| !ins.contains(o));
        Ok(vec![t])
    }
    pub fn tx_confirmations(&self, txid: &str) -> Result<Option<u64>, String> {
        let c = self.chain.borrow();
        Ok(c.landed.get(txid).map(|h| c.height.saturating_sub(*h)))
    }
}

//BOOKTYPES
impl XmrBook {
//SDL
}
pub struct Slot { pub msg: PayoutMsg, pub born_ms: u64 }
pub struct Held { pub reserve: Vec<String> }
pub enum WireMsg { XmrPayoutRound(Vec<u8>) }
/// SIMULATED: what the lane reads of its node. Its owed book is the peg's (`peg`), and its release lane is the real one: the queue,
/// this custodian's signature, the gathering book, the frame at the vault's threshold and the fold. `released` holds every release
/// this custodian signed (round id, burns).
//RELOUT
thread_local! { static KEPT_AT: RefCell<PathBuf> = RefCell::new(PathBuf::new()); }
/// SIMULATED: the name of the file of the member whose node runs now (a node names it by its state directory and port); the file
/// itself is real, written and read through the keystore's unsealed path
fn release_kept_path() -> PathBuf { KEPT_AT.with(|k| k.borrow().clone()) }
fn kept_at(id: [u8; 32]) -> PathBuf { PathBuf::from(format!("s{}-kept-{}", SCEN.with(|s| s.get()), id[0])) }
fn as_member(id: [u8; 32]) { KEPT_AT.with(|k| *k.borrow_mut() = kept_at(id)); }
pub struct Node {
    pub peg: crate::peg::PegLedger,
    pub objects_fold_journal: VecDeque<(u64, crate::peg::PegLedger, Option<()>)>,
    pub served_seq: u64,
    pub me: [u8; 32],
    pub members: Vec<[u8; 32]>,
    pub released: Vec<([u8; 32], Vec<[u8; 32]>)>,
    pub release_own_pending: Vec<(u32, [u8; 32], Vec<[u8; 32]>, Vec<[u8; 32]>)>,
    pub release_book: BTreeMap<(u32, [u8; 32]), (Vec<[u8; 32]>, Vec<[u8; 32]>, Vec<crate::psm::MintAttestor>)>,
    pub release_kept: Vec<(u32, [u8; 32], Vec<[u8; 32]>, Vec<[u8; 32]>)>,
    pub release_kept_fold: Vec<((u32, [u8; 32]), u64)>,
    pub release_kept_unread: bool,
    pub validators: crate::peg::Members,
}
fn node_of(owed: impl IntoIterator<Item = [u8; 32]>, me: [u8; 32], members: &[[u8; 32]]) -> Node {
    let mut peg = crate::peg::PegLedger::default();
    peg.spent_burns.extend(owed);
    Node { peg, me, objects_fold_journal: VecDeque::new(), served_seq: 1_001, members: members.to_vec(), released: Vec::new(), release_own_pending: Vec::new(), release_book: BTreeMap::new(), release_kept: Vec::new(), release_kept_fold: Vec::new(), release_kept_unread: false, validators: crate::peg::Members(members.to_vec()) }
}
impl Node {
    // SIMULATED: the fold advances by explicit steps. No reorg in this scenario.
    const SPINE_RING_LEN: usize = 64;
    pub fn spine_is_stale(&self) -> bool { false }
    pub fn anchor_ring_newest(&self) -> u64 { self.served_seq.saturating_sub(1) }
//PEER_RELEASE
//RBMAX
//NODEREL
//NODEKEPT
    pub fn vault_seats_sorted(&self, _vault: u32) -> Vec<[u8; 32]> {
        let mut m = self.members.clone();
        m.sort();
        m
    }
    pub fn own_vault_coins_leaving(&self) -> bool { false }
    pub fn vault_here(&self) -> u32 { 0 }
    pub fn payout_final_time_ms(&self) -> u64 { u64::MAX }
    pub fn ledger_here(&self, _asset: u32) -> u32 { 0 }
//SROBS
    pub fn peg(&self) -> &crate::peg::PegLedger { &self.peg }
    pub fn payout_final_height(&self) -> u64 { 1_000 }
    pub fn tip_height(&self) -> u64 { TIP.with(|t| t.get()) } // SIMULATED: the MonerousD tip, payout-final at once (`payout_final_height`)
    pub fn custody_set_here(&self) -> Vec<[u8; 32]> { self.members.clone() }
    pub fn custody_vault_of(&self, id: &[u8; 32]) -> Option<Vec<[u8; 32]>> { self.members.contains(id).then(|| self.members.clone()) }
    pub fn custodian_id(&self) -> Option<[u8; 32]> { Some(self.me) }
}
/// SIMULATED: the custody lane's wallet (none on a relay)
pub struct CustodyLane { pub w: Option<WalletRpc> }
impl CustodyLane { pub fn rpc(&self) -> Option<&WalletRpc> { self.w.as_ref() } }

#[derive(Default)]
pub struct XmrPayoutLane { pub book: XmrBook, pub book_path: PathBuf, pub slots: BTreeMap<[u8; 32], Slot>, pub pins: BTreeMap<[u8; 32], XmrPin>, pub pins_path: PathBuf, pub last_poll_ms: u64, pub rebalance_costs: BTreeMap<String, (u64, [u8; 32])> }

impl XmrPayoutLane {
    fn hold_unminted(_n: &Node, _r: &WalletRpc) -> Result<Held, String> { Ok(Held { reserve: Vec::new() }) } // SIMULATED: no deposit
    fn sign(s: Option<(&[u8], &[u8])>, _st: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> { s.map(|(pk, _)| (pk.to_vec(), vec![1])) } // SIMULATED
    fn deposit_sweep_leg(_sid: &[u8; 32]) -> [u8; 32] { [0xFE; 32] } // SIMULATED: no sweep
    fn save_rebalance_costs(&self) {}
    fn swept_deposits(_n: &Node, _r: &WalletRpc) -> Result<Vec<[u8; 32]>, String> { Ok(Vec::new()) } // SIMULATED: no sweep
    fn verify_sweep(&self, _m: &PayoutMsg, _r: &WalletRpc) -> Option<Vec<(String, u64)>> { None } // out of scope here
    fn verify_rebalance(&self, _m: &PayoutMsg, _n: &Node, _r: &WalletRpc) -> Option<Vec<(String, u64)>> { None } // out of scope here
    fn rebalance_leg_id(_n: &Node, _from: u32) -> Option<[u8; 32]> { None } // SIMULATED: no part at rest
//METHODS
//VERIFY
//SETTLE
//FEEOK
    pub fn tick(&mut self, node: &mut Node, rpc: &WalletRpc, signer: Option<(&[u8], &[u8])>, members: &[[u8; 32]], now_ms: u64, proposer: bool) -> Vec<WireMsg> {
        let mut out: Vec<WireMsg> = Vec::new();
        let members: Vec<[u8; 32]> = members.to_vec();
        let sid = set_id(&members);
        let me = node.me;
        self.last_poll_ms = now_ms;
        let k = threshold(members.len()) as usize;
        let part_id: Option<[u8; 32]> = None;
        out.extend(self.settle(node, rpc, signer, k));
//LOCKPRUNE
//PRUNE
//SLOTPRUNE
//WATCH
//STALE
//RELAYSIGN
//RESEND
        if !proposer {
            return out;
        }
        let sweepable: BTreeSet<String> = BTreeSet::new(); // SIMULATED: no minted deposit to sweep
//PROPOSE_PASS
    }
    pub fn prune_pins(&mut self) {
//PRUNE9
    }
    pub fn restart(&mut self) {
        let (book_path, pins_path) = (self.book_path.clone(), self.pins_path.clone());
//LOADBOOK
//LOADPINS
//RESTORE
        *self = XmrPayoutLane { book, book_path, slots, pins, pins_path, last_poll_ms: 0, rebalance_costs: BTreeMap::new() };
    }
}

static mut FAILS: u32 = 0;
fn claim(id: &str, ok: bool, what: &str) {
    println!("{} {id}: {what}", if ok { "PASS" } else { "FAIL" });
    if !ok { unsafe { FAILS += 1 }; }
}
fn m(b: u8) -> [u8; 32] { [b; 32] }
fn ob(dest: &str, v: u64) -> XmrObligation { XmrObligation { release_atomic: v, redeem_to: dest.into(), burn_height: 1, pay_after: 0, deposit: false, booked_xmr_height: 0 } }
fn pm(sid: [u8; 32], legs: &[[u8; 32]], signers: &[[u8; 32]]) -> PayoutMsg {
    PayoutMsg { set_id: sid, legs: legs.to_vec(), txset: String::new(), signers: signers.to_vec(), txids: vec![], submitted: false, settled: false, signer_pk: vec![], sig: vec![] //PMEXTRA
    }
}
fn pin_lit(msg: PayoutMsg, dests: Vec<(String, u64)>, inputs: Vec<(String, u64)>) -> XmrPin {
    XmrPin { msg, dests, inputs, gone_since_ms: None //PINEXTRA
    }
}
fn build_of(m: &PayoutMsg) -> u32 {
//BUILDOF
}
fn rebuild_wait(n: usize, k: usize) -> u64 {
//WAITFN
}

thread_local! { static SCEN: Cell<u32> = Cell::new(0); }
pub struct Member { pub lane: XmrPayoutLane, pub custody: CustodyLane, pub node: Node, pub id: [u8; 32], pub up: bool }
impl Member {
    fn w(&self) -> &WalletRpc { self.custody.w.as_ref().expect("a custodian's wallet") }
}
fn pins_at(id: [u8; 32]) -> PathBuf { PathBuf::from(format!("s{}-pins-{}", SCEN.with(|s| s.get()), id[0])) }
fn book_at(id: [u8; 32]) -> PathBuf { PathBuf::from(format!("s{}-book-{}", SCEN.with(|s| s.get()), id[0])) }
fn member(chain: &Rc<RefCell<Chain>>, id: [u8; 32], members: &[[u8; 32]], legs: &[([u8; 32], &str, u64)]) -> Member {
    let k = threshold(members.len()) as usize;
    let node = node_of(legs.iter().map(|l| l.0), id, members);
    let mut lane = XmrPayoutLane::default();
    lane.pins_path = pins_at(id);
    lane.book_path = book_at(id);
    // each burn the chain owes enters through the lane's own intake, which writes the book's file
    for (l, d, v) in legs { lane.book_obligation(&node, *l, *v, d.to_string(), 1, 0); }
    Member { lane, custody: CustodyLane { w: Some(WalletRpc::new(chain.clone(), id[0], k)) }, node, id, up: true }
}
fn relay_node(id: [u8; 32], members: &[[u8; 32]]) -> Member {
    let mut lane = XmrPayoutLane::default();
    lane.pins_path = pins_at(id);
    lane.book_path = book_at(id);
    Member { lane, custody: CustodyLane { w: None }, node: node_of([], id, members), id, up: true }
}
thread_local! {
    static CUR: RefCell<Option<Rc<RefCell<Chain>>>> = RefCell::new(None);
}
fn fresh_chain(amounts: &[u64]) -> Rc<RefCell<Chain>> {
    SCEN.with(|s| s.set(s.get() + 1));
    HOLD.with(|h| h.set(false));
    FOLDS.with(|f| f.borrow_mut().clear());
    LAST_FRAME.with(|l| *l.borrow_mut() = None);
    let c = Rc::new(RefCell::new(Chain::default()));
    for a in amounts { c.borrow_mut().add(*a); }
    c.borrow_mut().height = 20;
    CUR.with(|x| *x.borrow_mut() = Some(c.clone()));
    c
}
fn bytes_of(w: &WireMsg) -> Vec<u8> { match w { WireMsg::XmrPayoutRound(b) => b.clone() } }
fn on(x: &mut Member, b: &[u8]) -> (bool, Vec<WireMsg>) {
    let key = x.id;
    let none: [u8; 0] = [];
    x.lane.on_payout(b, &mut x.node, &x.custody, Some((&key[..], &none[..])))
}
/// SIMULATED mesh: every member that is up hears a message unless `lost(from, to)`; a node relays what it finds fresh and
/// sends what its answer sends
fn gossip(ms: &mut [Member], from: usize, outs: Vec<WireMsg>, lost: &dyn Fn(usize, usize) -> bool) {
    let mut q: VecDeque<(usize, Vec<u8>)> = outs.iter().map(|w| (from, bytes_of(w))).collect();
    let mut steps = 0u32;
    while let Some((src, b)) = q.pop_front() {
        steps += 1;
        if steps > 50_000 {
            println!("NOTE: the mesh did not settle in 50000 deliveries");
            return;
        }
        for to in 0..ms.len() {
            if to == src || !ms[to].up || lost(src, to) {
                continue;
            }
            let (fresh, more) = on(&mut ms[to], &b);
            if fresh {
                q.push_back((to, b.clone()));
            }
            for w in more {
                q.push_back((to, bytes_of(&w)));
            }
        }
    }
}
fn tick_one(ms: &mut [Member], i: usize, members: &[[u8; 32]], now: u64, proposer: bool, lost: &dyn Fn(usize, usize) -> bool) {
    if !ms[i].up || ms[i].custody.w.is_none() {
        return;
    }
    as_member(ms[i].id);
    let outs = {
        let x = &mut ms[i];
        let key = x.id;
        let none: [u8; 0] = [];
        let w = x.custody.w.as_ref().expect("a wallet");
        x.lane.tick(&mut x.node, w, Some((&key[..], &none[..])), members, now, proposer)
    };
    gossip(ms, i, outs, lost);
    release_step(ms, i);
}
thread_local! {
    static FOLDS: RefCell<Vec<([u8; 32], Vec<[u8; 32]>, usize)>> = RefCell::new(Vec::new());
    static LAST_FRAME: RefCell<Option<(release_confirm_tx::ReleaseConfirmTx, Vec<u8>, Vec<psm::MintAttestor>)>> = RefCell::new(None);
}
/// the release lane (`NodeRuntime::release_tick`), SIMULATED gossip and block: member `i` signs what its payout lane queued
/// (`own_release_sig`), every member up gathers the signature (`release_sig_ingest`), and a release a node holds at the vault's
/// threshold (`release_ready_to_frame`) is folded by every node (`apply_release_confirm`), as a block carrying it would be
thread_local! { static HOLD: Cell<bool> = Cell::new(false); }
// SIMULATED: the MonerousD tip (R4 restarts a node from a checkpoint older than its kept file)
thread_local! { static TIP: Cell<u64> = Cell::new(1_000); }
fn release_step(ms: &mut [Member], i: usize) {
    if HOLD.with(|h| h.get()) {
        return; // SIMULATED: the releases wait, queued and unsigned, as before the release lane's next tick
    }
    as_member(ms[i].id);
    let v = pqauth::SimVerifier;
    let key = ms[i].id;
    for (ledger, txid, burns, swept) in std::mem::take(&mut ms[i].node.release_own_pending) {
        let Some(s) = ms[i].node.own_release_sig(&key, &key, ledger, &txid, &burns, &swept) else { continue };
        ms[i].node.released.push((txid, s.released.clone()));
        for j in 0..ms.len() {
            if j == i || ms[j].up {
                ms[j].node.release_sig_ingest(&s, &v);
            }
        }
    }
    for j in 0..ms.len() {
        let Some(t) = ms[j].node.release_ready_to_frame(&v) else { continue };
        ms[j].node.release_book.remove(&(t.ledger, t.txid));
        let msg = release_confirm_tx::release_statement(t.ledger, &t.txid, &t.released, &t.swept);
        let atts: Vec<psm::MintAttestor> = t.attestors.iter().map(|(pk, sig)| psm::MintAttestor { pubkey: pk.clone(), sig: sig.clone() }).collect();
        let applied = ms.iter_mut().map(|x| {
            let before = x.node.peg.clone();
            let ordinal = x.node.anchor_ring_newest();
            let result = x.node.apply_release_confirm(t.ledger, &t.released, &t.swept, &msg, &v, &atts);
            if result == peg::PegOutcome::ConfidentialRedeemed {
                x.node.objects_fold_journal.push_back((ordinal, before, None));
            }
            result
        }).filter(|o| *o == peg::PegOutcome::ConfidentialRedeemed).count();
        FOLDS.with(|f| f.borrow_mut().push((t.txid, t.released.clone(), applied)));
        LAST_FRAME.with(|l| *l.borrow_mut() = Some((t, msg, atts)));
    }
}
/// how many times the chain folded a release of round `id` (each fold moved every node's owed book)
fn folds(id: &[u8; 32]) -> usize { FOLDS.with(|f| f.borrow().iter().filter(|r| r.0 == *id && r.2 > 0).count()) }
fn owed_all(ms: &[Member], legs: &[[u8; 32]]) -> bool { ms.iter().all(|x| legs.iter().all(|l| x.node.peg.release_pending(l))) }
fn owed_any(ms: &[Member], legs: &[[u8; 32]]) -> bool { ms.iter().any(|x| legs.iter().any(|l| x.node.peg.release_pending(l))) }
fn run(ms: &mut [Member], members: &[[u8; 32]], prop: usize, from: u64, to: u64, lost: &dyn Fn(usize, usize) -> bool) {
    let mut t = from;
    while t <= to {
        for i in 0..ms.len() {
            tick_one(ms, i, members, t, i == prop, lost);
        }
        t += XMR_PAYOUT_POLL_MS;
    }
}
fn none_lost(_: usize, _: usize) -> bool { false }
/// the height the round's own transaction landed at, if it landed
fn landed_at(chain: &Rc<RefCell<Chain>>) -> Option<u64> {
    let c = chain.borrow();
    c.log.iter().find(|(t, _)| t.starts_with('x')).and_then(|(t, _)| c.landed.get(t).copied())
}
/// the chain at each of `heights` in turn, one poll each: true when at every one P and A released nothing, nothing folded, both
/// nodes owe every burn, and the recipients hold `want`; the observations as `height-or-depth:(P, A)/folds/owed/(u1, u2)`
#[allow(clippy::too_many_arguments)]
fn walk(ms: &mut [Member], members: &[[u8; 32]], chain: &Rc<RefCell<Chain>>, id: &[u8; 32], legs: &[[u8; 32]], from: u64, heights: &[u64], base: u64, want: (Option<u64>, Option<u64>)) -> (bool, Vec<String>, u64) {
    let (mut ok, mut seen, mut t) = (true, Vec::new(), from);
    for h in heights {
        chain.borrow_mut().height = *h;
        run(ms, members, 0, t, t + XMR_PAYOUT_POLL_MS, &none_lost);
        t += 2 * XMR_PAYOUT_POLL_MS;
        let rel = (releases(&ms[0], id).len(), releases(&ms[1], id).len());
        let (f, owed) = (folds(id), owed_all(&ms[..2], legs));
        let recv = { let c = chain.borrow(); (c.recv.get("u1").copied(), c.recv.get("u2").copied()) };
        ok &= rel == (0, 0) && f == 0 && owed && recv == want;
        seen.push(format!("{}:{rel:?}/{f}/{owed}/{recv:?}", h - base));
    }
    (ok && !heights.is_empty(), seen, t)
}
fn paid_once(chain: &Rc<RefCell<Chain>>, legs: &[([u8; 32], &str, u64)]) -> (bool, Vec<u32>) {
    let p = chain.borrow().paid.clone();
    let n: Vec<u32> = legs.iter().map(|l| p.get(l.1).copied().unwrap_or(0)).collect();
    (n.iter().all(|c| *c == 1), n)
}
fn inputs_of(msg: &PayoutMsg) -> BTreeSet<String> { decode(&msg.txset).0.into_iter().collect() }
/// the releases a member signed for round `id`, each as its burns
fn releases(x: &Member, id: &[u8; 32]) -> Vec<Vec<[u8; 32]>> { x.node.released.iter().filter(|r| r.0 == *id).map(|r| r.1.clone()).collect() }
fn round_set(chain: &Rc<RefCell<Chain>>) -> Option<BTreeSet<String>> {
    chain.borrow().log.iter().find(|(t, _)| t.starts_with('x')).map(|(_, i)| i.iter().cloned().collect())
}
struct Lcg(u64);
impl Lcg { fn next(&mut self) -> u64 { self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); self.0 >> 33 } }

fn peer_settlement() {
    let poll = XMR_PAYOUT_POLL_MS;
    let members = [m(1),m(2),m(4)];
    let legs = [(m(0x71), "u1", 40u64), (m(0x72), "u2", 25)];
    let chain = fresh_chain(&[70,70,20]);
    let mut ms: Vec<Member> = members.iter().map(|id| member(&chain,*id,&members,&legs)).collect();
    // The third node still follows release blocks, but its wallet does not join the round.
    ms[2].up = false;
    let other = m(0x73);
    ms[2].node.peg.spent_burns.insert(other);
    {
        let peer=&mut ms[2];
        peer.lane.book_obligation(&peer.node,other,17,"u3".into(),1,0);
    }
    run(&mut ms,&members,0,poll,3*poll,&none_lost);
    chain.borrow_mut().height += 10;
    run(&mut ms,&members,0,4*poll,8*poll,&none_lost);
    let once = paid_once(&chain,&legs).0;
    let ids=[legs[0].0,legs[1].0];
    let folded = !owed_any(&ms,&ids) && ms[2].node.objects_fold_journal.len()==1;
    ms[2].up = true;
    tick_one(&mut ms,2,&members,9*poll,false,&none_lost);
    ms[2].lane.restart();
    let kept = ids.iter().all(|id| ms[2].lane.book.obligations.contains_key(id));
    ms[2].node.served_seq += Node::SPINE_RING_LEN as u64;
    tick_one(&mut ms,2,&members,10*poll,false,&none_lost);
    ms[2].lane.restart();
    let peer=&ms[2];
    let remaining=peer.lane.book.obligations.len();
    let clean = remaining==1 && peer.lane.book.obligations.contains_key(&other)
        && peer.node.peg.release_pending(&other) && peer.node.released.is_empty()
        && ids.iter().all(|id| !peer.lane.book.locks.contains_key(id));
    claim("R5", once && folded && kept && clean && paid_once(&chain,&legs).0,
        &format!("paid once {once}, all folded {folded}, retained while reversible {kept}, third book after reload {remaining}, only unpaid leg {clean}"));
}

fn main() {
    let poll = XMR_PAYOUT_POLL_MS;
    let (p, a, d, b) = (m(1), m(2), m(3), m(4));
    let legs = [(m(0x71), "u1", 40u64), (m(0x72), "u2", 25)];
    let leg_ids: Vec<[u8; 32]> = legs.iter().map(|l| l.0).collect();
    let three = [p, a, b];
    let four = [p, a, d, b];
    let (w3, w4) = (rebuild_wait(3, 2), rebuild_wait(4, 3));
    let hour = 60 * 60_000;
    let rid = |members: &[[u8; 32]]| pm(set_id(members), &leg_ids, &[p]).id();
    let mk3 = |chain: &Rc<RefCell<Chain>>| -> Vec<Member> { three.iter().map(|x| member(chain, *x, &three, &legs)).collect() };
    let mk4 = |chain: &Rc<RefCell<Chain>>| -> Vec<Member> { four.iter().map(|x| member(chain, *x, &four, &legs)).collect() };

    // P1
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        ms[2].up = false;
        tick_one(&mut ms, 0, &three, poll, true, &|x, _| x == 1);
        let done = chain.borrow().paid.len() == 2;
        ms[1].lane.restart();
        run(&mut ms, &three, 0, 2 * poll, w3 + hour, &none_lost);
        let (once, n) = paid_once(&chain, &legs);
        claim("P1", done && once, &format!("n=3: A completed and relayed P's set ({done}), its broadcast lost, A restarted; an hour of polls; payments per burn {n:?}"));
    }
    // P2
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk4(&chain);
        ms[3].up = false;
        ms[2].w().fail_submit.set(1);
        tick_one(&mut ms, 0, &four, poll, true, &|x, _| x == 2);
        let held = ms[2].lane.slots.values().map(|s| s.msg.clone()).find(|s| s.signers.len() == 3);
        ms[1].lane.restart();
        ms[2].lane.slots.clear();
        ms[2].lane.pins.clear();
        run(&mut ms, &four, 0, 2 * poll, 2 * w4 + 10 * poll, &none_lost);
        let late = held.as_ref().map(|h| ms[2].w().submit_multisig(&h.txset).is_ok());
        let (once, n) = paid_once(&chain, &legs);
        claim("P2", held.is_some() && once, &format!("n=4: D held a complete set ({}), withheld it, forgot the round and signed it again; its late relay of the first landed: {late:?}; payments per burn {n:?}", held.is_some()));
    }
    // P3
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let one = [p];
        let mut ms = vec![member(&chain, p, &one, &legs)];
        tick_one(&mut ms, 0, &one, poll, true, &none_lost);
        let id = rid(&one);
        let first = ms[0].lane.slots.get(&id).map(|s| s.msg.clone());
        ms[0].lane.restart();
        run(&mut ms, &one, 0, 2 * poll, 2 * poll + rebuild_wait(1, 1) + 6 * poll, &none_lost);
        let back = ms[0].lane.slots.get(&id).is_some_and(|s| first.as_ref().is_some_and(|f| s.msg.submitted && s.msg.txids == f.txids && !f.txids.is_empty()));
        let (once, n) = paid_once(&chain, &legs);
        let txs = chain.borrow().txs;
        claim("P3", once && back && txs == 1, &format!("one custodian relayed ({:?}) and restarted: transactions on the chain {txs}, round back in flight with its transactions {back}; payments per burn {n:?}", first.map(|f| f.txids)));
    }
    // P4
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        ms[2].up = false;
        let id = rid(&three);
        ms[1].w().stale.set(true);
        tick_one(&mut ms, 0, &three, poll, true, &none_lost);
        ms[1].w().stale.set(false);
        let pinned: BTreeSet<String> = ms[0].lane.slots.get(&id).map(|s| inputs_of(&s.msg)).unwrap_or_default();
        let ins: Vec<String> = pinned.iter().cloned().collect();
        let other = chain.borrow_mut().submit(&ins, &[("u9".to_string(), 60)]).is_ok();
        let (mut early, mut t) = (false, 2 * poll);
        while t <= poll + XMR_PIN_GONE_MS + w3 + 10 * poll {
            for i in 0..3 {
                tick_one(&mut ms, i, &three, t, i == 0, &none_lost);
            }
            if t < poll + XMR_PIN_GONE_MS && ms[0].lane.slots.get(&id).is_some_and(|s| inputs_of(&s.msg) != pinned) {
                early = true;
            }
            t += poll;
        }
        let fresh = round_set(&chain).is_some_and(|s| s.is_disjoint(&pinned));
        let (once, n) = paid_once(&chain, &legs);
        claim("P4", other && !early && fresh && once, &format!("another transaction spent the pinned output ({other}): a set from other outputs before that spend is final {early}; the round's set that landed spent other outputs {fresh}; payments per burn {n:?}"));
    }
    // P5
//P5
    // P6
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        ms[2].up = false;
        let id = rid(&three);
        tick_one(&mut ms, 0, &three, poll, true, &|_, _| true);
        let first = ms[0].lane.slots.get(&id).map(|s| inputs_of(&s.msg)).unwrap_or_default();
        ms[0].lane.restart();
        run(&mut ms, &three, 0, 2 * poll, 2 * poll + w3 + 10 * poll, &none_lost);
        let landed = round_set(&chain);
        let same = landed.as_ref() == Some(&first);
        let (once, n) = paid_once(&chain, &legs);
        claim("P6", same && once, &format!("P restarted mid-round: the set that landed spends the first outputs {same} ({first:?} then {landed:?}); payments per burn {n:?}"));
    }
//P7P8
    // P9
//P9
    // P10
    {
        let mut l = XmrPayoutLane::default();
        for (n, dd, v) in &legs { l.book.obligations.insert(*n, ob(dd, *v)); }
        l.book.locks.insert(legs[0].0, m(0xAA));
        let node = node_of(leg_ids.iter().copied(), p, &three);
        let pay: Vec<[u8; 32]> = l.payable_legs(&node).iter().map(|(n, _)| *n).collect();
        claim("P10", pay == vec![legs[1].0], &format!("a burn locked to a round with no slot here is payable: {}; the unlocked owed burn is: {}", pay.contains(&legs[0].0), pay.contains(&legs[1].0)));
    }
    // P11
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        ms[2].up = false;
        let id = rid(&three);
        ms[1].w().stale.set(true);
        tick_one(&mut ms, 0, &three, poll, true, &none_lost);
        let kept = leg_ids.iter().all(|l| ms[1].lane.book.locks.get(l) == Some(&id));
        claim("P11", kept, &format!("a member whose wallet refused to sign keeps its locks: {kept}"));
    }
    // P12
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        let mut own = pm(set_id(&three), &[legs[0].0], &[p]);
        own.txset = encode(&["o0".to_string()], &[("u1".to_string(), 39)], 99, &[1], 1);
        let own_id = own.id();
        ms[0].lane.book.locks.insert(legs[0].0, own_id);
        ms[0].lane.slots.insert(own_id, Slot { msg: own, born_ms: 0 });
        tick_one(&mut ms, 0, &three, w3, false, &|_, _| true);
        claim("P12", !ms[0].lane.slots.contains_key(&own_id) && ms[0].lane.book.locks.get(&legs[0].0) == Some(&own_id), &format!("a stale own proposal is dropped ({} slots left) and its lock stays ({})", ms[0].lane.slots.len(), ms[0].lane.book.locks.contains_key(&legs[0].0)));
    }
    // P13
//P13
    // P14
//P14
    // P15
//P15
    // C1
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        ms[2].up = false;
        ms[1].w().stale.set(true);
        tick_one(&mut ms, 0, &three, poll, true, &none_lost);
        let refused = chain.borrow().log.is_empty();
        ms[1].w().stale.set(false);
        run(&mut ms, &three, 0, 2 * poll, 2 * poll + w3 + 10 * poll, &none_lost);
        let landed = round_set(&chain).is_some();
        let (once, n) = paid_once(&chain, &legs);
        claim("C1", refused && landed && once, &format!("control: a set refused for stale state ({refused}) is signed again or built again and lands ({landed}); payments per burn {n:?}"));
    }
    // N1
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk4(&chain);
        ms[3].up = false;
        let id = rid(&four);
        tick_one(&mut ms, 0, &four, poll, true, &|_, y| y == 2);
        let ann = ms[0].lane.pins.get(&id).map(|q| q.msg.clone()).expect("P's round");
        if let Some(w) = ms[0].lane.broadcast(&ann) {
            on(&mut ms[2], &bytes_of(&w));
        }
        run(&mut ms, &four, 0, 2 * poll, 3 * poll, &|x, y| y == 2 && x != 2);
        let split: Vec<usize> = (1..3).map(|i| ms[i].lane.slots.values().map(|s| s.msg.signers.len()).max().unwrap_or(0)).collect();
        let stuck = chain.borrow().log.is_empty();
        let moved = chain.borrow().nonce + 1;
        chain.borrow_mut().stale_below = moved;
        run(&mut ms, &four, 0, 4 * poll, 4 * poll + 2 * w4 + 10 * poll, &none_lost);
        let (once, n) = paid_once(&chain, &legs);
        let builds = ms[0].lane.pins.get(&id).map(|q| build_of(&q.msg));
        claim("N1", stuck && once && builds == Some(1), &format!("n=4, B down, A's set kept from D: the round stood unpaid ({stuck}) with partial sets of {split:?} signatures at A and D, then every set built so far went stale; P's first rebuild (its record's build {builds:?}) paid each burn {n:?}"));
    }
//V2CLAIMS
    // N5
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[1].w().fail_submit.set(1);
        tick_one(&mut ms, 0, &three, poll, true, &none_lost);
        let unrelayed = chain.borrow().log.is_empty();
        ms[1].up = false;
        run(&mut ms, &three, 0, 2 * poll, 8 * poll, &none_lost);
        let (once, n) = paid_once(&chain, &legs);
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 0, 9 * poll, 9 * poll, &none_lost);
        let rel = (releases(&ms[0], &id), releases(&ms[2], &id));
        let gate = rel.0 == vec![leg_ids.clone()] && rel.1 == vec![leg_ids.clone()];
        claim("N5", unrelayed && once && gate, &format!("A completed P's set, its relay failed ({unrelayed}) and it went down: payments per burn {n:?}; Monero-final, P and B each released the round's burns once: {gate}"));
    }
    // N6
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        ms[2].up = false;
        let id = rid(&three);
        let k = threshold(3) as usize;
        tick_one(&mut ms, 0, &three, poll, true, &|x, _| x == 1);
        let paid = chain.borrow().paid.len() == 2;
        ms[1].lane.restart();
        let restored = ms[1].lane.slots.get(&id).is_some_and(|s| s.msg.submitted || (s.msg.signers.len() >= k && !s.msg.txids.is_empty()));
        tick_one(&mut ms, 1, &three, 2 * poll, false, &none_lost);
        chain.borrow_mut().height += 10;
        tick_one(&mut ms, 1, &three, 3 * poll, false, &none_lost);
        tick_one(&mut ms, 0, &three, 3 * poll, false, &none_lost);
        let (a_gate, p_gate) = (releases(&ms[1], &id) == vec![leg_ids.clone()], releases(&ms[0], &id) == vec![leg_ids.clone()]);
        claim("N6", paid && restored && a_gate && p_gate, &format!("A relayed P's set ({paid}) before anyone heard and restarted: its slot came back complete from its file ({restored}); Monero-final, A released the round's burns once {a_gate}, and P after A's next poll {p_gate}"));
    }
    // N7
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk4(&chain);
        ms[1].up = false;
        let (mut at, mut d_at, mut t) = (None, None, poll);
        while t <= poll + 2 * w4 + 20 * poll && at.is_none() {
            for i in 0..4 {
                tick_one(&mut ms, i, &four, t, i == 0, &none_lost);
                if d_at.is_none() && ms[2].lane.slots.values().any(|s| s.msg.signers.contains(&d)) {
                    d_at = Some(t);
                }
            }
            if round_set(&chain).is_some() {
                at = Some(t);
            }
            t += poll;
        }
        ms[1].up = true;
        run(&mut ms, &four, 0, t, t + 10 * poll, &none_lost);
        let (once, n) = paid_once(&chain, &legs);
        let bound = poll + 2 * poll + poll;
        claim("N7", once && at.is_some() && at == d_at && at.is_some_and(|x| x <= bound), &format!("n=4, A (first in the order) down: D signed at {d_at:?} ms, B on receipt, the set landed at {at:?} ms (proposed at {poll}, bound one skip and a poll: {bound}); A back up after; payments per burn {n:?}"));
    }
    // N8
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk4(&chain);
        ms.push(relay_node(m(9), &four));
        ms[2].up = false;
        ms[3].up = false;
        tick_one(&mut ms, 1, &four, 7 * poll, false, &none_lost);
        ms[4].lane.last_poll_ms = 7 * poll;
        tick_one(&mut ms, 0, &four, 8 * poll, true, &none_lost);
        let id = rid(&four);
        let born_a = ms[1].lane.slots.get(&id).filter(|s| s.msg.signers.contains(&a)).map(|s| s.born_ms);
        let born_r = ms[4].lane.slots.get(&id).map(|s| s.born_ms);
        claim("N8", born_a == Some(7 * poll) && born_r == Some(7 * poll), &format!("slots written on receipt are born at the receiver's last poll ({}): custodian A (after signing) {born_a:?}, relay {born_r:?}", 7 * poll));
    }
    // N9
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk4(&chain);
        ms[2].up = false;
        ms[3].up = false;
        tick_one(&mut ms, 0, &four, poll, true, &none_lost);
        ms[3].up = true;
        let (mut at, mut t) = (None, 2 * poll);
        while t <= 2 * w4 + 20 * poll && at.is_none() {
            for i in 0..4 {
                tick_one(&mut ms, i, &four, t, i == 0, &none_lost);
            }
            if round_set(&chain).is_some() {
                at = Some(t);
            }
            t += poll;
        }
        let (once, n) = paid_once(&chain, &legs);
        claim("N9", once && at.is_some_and(|x| x <= 7 * poll), &format!("n=4, D down, B down while P announced and A signed, then up: the set landed at {at:?} ms (bound {}, P's rebuild wait {w4}); payments per burn {n:?}", 7 * poll));
    }

    // H1
    {
        let chain = fresh_chain(&[70, 70, 20, 30]);
        let early = chain.borrow_mut().submit(&["o3".to_string()], &[("old".to_string(), 25)]).expect("an earlier payout lands");
        chain.borrow_mut().height += 10;
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[2].up = false;
        chain.borrow_mut().hold = true;
        run(&mut ms, &three, 0, poll, 3 * poll, &none_lost);
        let waiting = chain.borrow().pool.len() == 1 && round_set(&chain).is_none();
        let change = ms[0].lane.pins.get(&id).map(|q| q.inputs.iter().map(|x| x.1).sum::<u64>().saturating_sub(65));
        let twin = chain.borrow().outs.iter().any(|o| o.3 == early && Some(o.1) == change);
        let relayer_reads_spent = (0..2).any(|i| ms[i].w().pending.borrow().len() > 0);
        let h0 = chain.borrow().height;
        let blocks: Vec<u64> = (1..=12).map(|b| h0 + b).collect();
        let (pool_ok, pool_seen, t) = walk(&mut ms, &three, &chain, &id, &leg_ids, 4 * poll, &blocks, h0, (None, None));
        {
            let mut c = chain.borrow_mut();
            c.pool.clear(); // the pool dropped the round's transaction
            c.hold = false;
        }
        run(&mut ms, &three, 0, t, t + 2 * poll, &none_lost);
        let relanded = round_set(&chain).is_some();
        let at = landed_at(&chain).unwrap_or(u64::MAX / 2);
        let depths: Vec<u64> = (1..10).map(|d| at + d).collect();
        let (pre_ok, pre_seen, t) = walk(&mut ms, &three, &chain, &id, &leg_ids, t + 3 * poll, &depths, at, (Some(39), Some(24)));
        chain.borrow_mut().height = at + 10;
        run(&mut ms, &three, 0, t, t + poll, &none_lost);
        let paid = (releases(&ms[0], &id).len(), releases(&ms[1], &id).len());
        let (f, owed_after) = (folds(&id), owed_any(&ms[..2], &leg_ids));
        let recv = { let c = chain.borrow(); (c.recv.get("u1").copied(), c.recv.get("u2").copied()) };
        let (once, n) = paid_once(&chain, &legs);
        claim("H1", waiting && twin && relayer_reads_spent && pool_ok && relanded && pre_ok && paid == (1, 1) && f == 1 && !owed_after && recv == (Some(39), Some(24)) && once, &format!("an earlier payout {early}, final, left an output of the round's change {change:?} ({twin}); the round's set was relayed into the daemon's pool and held there ({waiting}; its relayer reads its outputs spent: {relayer_reads_spent}); each of twelve blocks while it waits, block:(P, A) releases/folds/owed/(u1, u2) {pool_seen:?}; the pool dropped it and the members relayed it again: landed {relanded}; each depth one to nine, depth:(P, A)/folds/owed/(u1, u2) {pre_seen:?}; ten deep, released {paid:?}, folded {f}, no node owes them ({}), u1 and u2 hold {recv:?}; payments per burn {n:?}", !owed_after));
    }
    // H2
    {
        let chain = fresh_chain(&[65, 20]);
        let early = chain.borrow_mut().submit(&["o1".to_string()], &[("old".to_string(), 20)]).expect("an earlier payout lands");
        chain.borrow_mut().height += 10;
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[2].up = false;
        run(&mut ms, &three, 0, poll, 3 * poll, &none_lost);
        let set = round_set(&chain);
        let exact = ms[0].lane.pins.get(&id).is_some_and(|q| q.inputs.iter().map(|x| x.1).sum::<u64>() == 65);
        // the set's last signer named the earlier payout as its transaction
        for x in ms.iter_mut() {
            if let Some(s) = x.lane.slots.get_mut(&id) {
                s.msg.txids = vec![early.clone()];
            }
        }
        let at = landed_at(&chain).unwrap_or(u64::MAX / 2);
        let depths: Vec<u64> = (1..10).map(|d| at + d).collect();
        let (pre_ok, pre_seen, t) = walk(&mut ms, &three, &chain, &id, &leg_ids, 4 * poll, &depths, at, (Some(39), Some(24)));
        chain.borrow_mut().height = at + 10;
        run(&mut ms, &three, 0, t, t + poll, &none_lost);
        let paid = (releases(&ms[0], &id).len(), releases(&ms[1], &id).len());
        let (f, owed_after) = (folds(&id), owed_any(&ms[..2], &leg_ids));
        let (once, n) = paid_once(&chain, &legs);
        claim("H2", set.is_some() && exact && pre_ok && paid == (1, 1) && f == 1 && !owed_after && once, &format!("a round with no change (exact cover {exact}) landed {}; its set names the earlier final payout {early}: each depth one to nine, depth:(P, A) releases/folds/owed/(u1, u2) {pre_seen:?}; ten deep, found among the wallet's own sends, released {paid:?}, folded {f}, no node owes them ({}); payments per burn {n:?}", set.is_some(), !owed_after));
    }
    // H3
    {
        let chain = fresh_chain(&[70, 70, 20, 65]);
        let early = chain.borrow_mut().submit(&["o3".to_string()], &[("old".to_string(), 65)]).expect("an earlier payout of the same sum lands");
        chain.borrow_mut().height += 10;
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[2].up = false;
        run(&mut ms, &three, 0, poll, 3 * poll, &none_lost);
        let same_sum = ms[0].w().sent_amount(&early).ok().flatten().is_some_and(|(a, f)| a + f == 65);
        for x in ms.iter_mut() {
            if let Some(s) = x.lane.slots.get_mut(&id) {
                s.msg.txids = vec![early.clone()];
            }
        }
        let at = landed_at(&chain).unwrap_or(u64::MAX / 2);
        let depths: Vec<u64> = (1..10).map(|d| at + d).collect();
        let (pre_ok, pre_seen, t) = walk(&mut ms, &three, &chain, &id, &leg_ids, 4 * poll, &depths, at, (Some(39), Some(24)));
        chain.borrow_mut().height = at + 10;
        run(&mut ms, &three, 0, t, t + poll, &none_lost);
        let paid = (releases(&ms[0], &id).len(), releases(&ms[1], &id).len());
        let (f, owed_after) = (folds(&id), owed_any(&ms[..2], &leg_ids));
        let (once, n) = paid_once(&chain, &legs);
        claim("H3", same_sum && round_set(&chain).is_some() && pre_ok && paid == (1, 1) && f == 1 && !owed_after && once, &format!("an earlier final payout {early} took exactly the round's 65 ({same_sum}); the round landed and its set names that payout: each depth one to nine, depth:(P, A) releases/folds/owed/(u1, u2) {pre_seen:?}; ten deep, released {paid:?}, folded {f}, no node owes them ({}); payments per burn {n:?}", !owed_after));
    }
    // V1
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        let id = rid(&three);
        let outs: Vec<String> = chain.borrow().outs.iter().map(|o| o.0.clone()).collect();
        for i in 1..3 {
            ms[i].w().blind.borrow_mut().extend(outs.iter().cloned());
            ms[i].w().fail_submit.set(1000);
        }
        run(&mut ms, &three, 0, poll, 3 * poll, &none_lost);
        let landed = round_set(&chain).is_some();
        let ins = round_set(&chain).unwrap_or_default();
        let blind_now = (1..3).all(|i| ms[i].w().held_outputs().map_or(false, |h| h.iter().filter(|o| o.out_id.as_ref().is_some_and(|x| ins.contains(x))).all(|o| !o.spent)));
        ms[0].up = false;
        for i in 1..3 {
            ms[i].w().fail_submit.set(0);
        }
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 1, 4 * poll, 7 * poll, &none_lost);
        let blind_rel = releases(&ms[1], &id).len() + releases(&ms[2], &id).len();
        let (f_blind, owed_blind, pays_blind) = (folds(&id), owed_all(&ms[1..], &leg_ids), paid_once(&chain, &legs).1);
        // SIMULATED state exchange: A imports B's state and B imports A's (`import_multisig` rescans from the outputs' block)
        for i in 1..3 {
            ms[i].w().blind.borrow_mut().clear();
        }
        run(&mut ms, &three, 1, 8 * poll, 9 * poll, &none_lost);
        let seen = (releases(&ms[1], &id).len(), releases(&ms[2], &id).len());
        let (f, owed_after) = (folds(&id), owed_any(&ms[1..], &leg_ids));
        let (once, n) = paid_once(&chain, &legs);
        claim("V1", landed && blind_now && blind_rel == 0 && f_blind == 0 && owed_blind && pays_blind == vec![1, 1] && seen == (1, 1) && f == 1 && !owed_after && once, &format!("P relayed the round (landed {landed}) and went down; A and B hold only their partial spend tags of its inputs, which read unspent to them ({blind_now}); ten deep, A proposing: releases they signed {blind_rel}, releases the chain folded {f_blind}, both burns still owed {owed_blind}, payments per burn {pays_blind:?}; after they exchange state, each released once {seen:?}, the chain folded {f} and neither owes them ({}); payments per burn {n:?}", !owed_after));
    }
    // L1
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        let id = rid(&three);
        run(&mut ms, &three, 0, poll, 3 * poll, &none_lost);
        let landed = round_set(&chain).is_some();
        let before = (folds(&id), owed_all(&ms, &leg_ids));
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 0, 4 * poll, 6 * poll, &none_lost);
        let (f, owed_after) = (folds(&id), owed_any(&ms, &leg_ids));
        let recv = { let c = chain.borrow(); (c.recv.get("u1").copied(), c.recv.get("u2").copied()) };
        let v = pqauth::SimVerifier;
        let replay: Vec<bool> = match LAST_FRAME.with(|l| l.borrow().clone()) {
            Some((t, msg, atts)) => ms.iter_mut().map(|x| x.node.apply_release_confirm(t.ledger, &t.released, &t.swept, &msg, &v, &atts) == peg::PegOutcome::Replay).collect(),
            None => Vec::new(),
        };
        let s1 = node_of(leg_ids.iter().copied(), p, &three).own_release_sig(&p, &p, 0, &id, &leg_ids, &[]).expect("P signs");
        let s2 = node_of(leg_ids.iter().copied(), a, &three).own_release_sig(&a, &a, 0, &id, &leg_ids, &[]).expect("A signs");
        let mut stranger = s1.clone();
        stranger.pubkey = m(9).to_vec();
        stranger.sig = pqauth::ml_dsa_sign(&release_confirm_tx::release_statement(0, &id, &s1.released, &[]), &m(9)).unwrap_or_default();
        let mut lone = node_of(leg_ids.iter().copied(), b, &three);
        let took_stranger = lone.release_sig_ingest(&stranger, &v);
        lone.release_sig_ingest(&s1, &v);
        let one = lone.release_ready_to_frame(&v).is_some();
        lone.release_sig_ingest(&s2, &v);
        let two = lone.release_ready_to_frame(&v).is_some();
        claim("L1", landed && before == (0, true) && f == 1 && !owed_after && recv == (Some(39), Some(24)) && replay == vec![true, true, true] && !took_stranger && !one && two, &format!("three custodians paid owed 40 and 25 (landed {landed}); under Monero's final depth: folds {}, every node owes both burns {}; ten deep: the chain folded the release {f} time(s), no node owes either ({}), and at that moment u1 and u2 hold {recv:?}; the framed release again: refused as a replay on every node {replay:?}; a stranger's signature gathered {took_stranger}; one custodian's signature frames {one}, two of three {two}", before.0, before.1, !owed_after));
    }
//NEWCLAIMS
    peer_settlement();
    let fails = unsafe { FAILS };
    println!("{fails} failed");
    std::process::exit(if fails == 0 { 0 } else { 1 });
}
'''

P5 = r'''    {
        let pin = |ins: &[(&str, u64)], paid: u64| pin_lit(pm([9; 32], &[], &[]), vec![("u".into(), paid)], ins.iter().map(|(k, v)| (k.to_string(), *v)).collect());
        let out = |k: &str, v: u64, spent: bool, frozen: bool| HeldOutput { tx_hash: format!("t{k}"), amount: v, spent, out_id: Some(k.into()), frozen, unlocked: true };
        let two = pin(&[("i1", 30), ("i2", 40)], 65);
        let cases: Vec<(&str, PinNow, PinNow)> = vec![
            ("both held", XmrPayoutLane::pin_now(&two, &[out("i1", 30, false, false), out("i2", 40, false, false)]), PinNow::Intact),
            ("one held frozen", XmrPayoutLane::pin_now(&two, &[out("i1", 30, false, true), out("i2", 40, false, false)]), PinNow::Wait),
            ("one spent, one not", XmrPayoutLane::pin_now(&two, &[out("i1", 30, true, false), out("i2", 40, false, false)]), PinNow::Gone),
            ("both spent, the change of 5 held", XmrPayoutLane::pin_now(&two, &[out("i1", 30, true, false), out("i2", 40, true, false), out("c", 5, false, false)]), PinNow::Wait),
            ("both spent, no change", XmrPayoutLane::pin_now(&two, &[out("i1", 30, true, false), out("i2", 40, true, false), out("c", 6, false, false)]), PinNow::Gone),
            ("both spent, zero change", XmrPayoutLane::pin_now(&pin(&[("i1", 30), ("i2", 40)], 70), &[out("i1", 30, true, false), out("i2", 40, true, false)]), PinNow::Wait),
            ("one not read, one held", XmrPayoutLane::pin_now(&two, &[out("i2", 40, false, false)]), PinNow::Wait),
        ];
        let bad: Vec<String> = cases.iter().filter(|c| c.1 != c.2).map(|c| format!("{}: {:?} not {:?}", c.0, c.1, c.2)).collect();
        claim("P5", bad.is_empty(), &format!("pin_now over {} cases, wrong: {bad:?}", cases.len()));
    }
'''

P7P8 = r'''    // P7 + P8
    {
        let mut g = Lcg(0x5EED);
        let (mut bad7, mut bad8, mut some, mut tried8) = (Vec::new(), Vec::new(), 0, 0);
        for case in 0..3000 {
            let n = 1 + (g.next() % 8) as usize;
            let held: Vec<HeldOutput> = (0..n).map(|i| HeldOutput { tx_hash: format!("t{i}"), amount: 1 + g.next() % 100, spent: g.next() % 5 == 0, out_id: if g.next() % 40 == 0 { None } else { Some(format!("k{i}")) }, frozen: g.next() % 6 == 0, unlocked: g.next() % 7 != 0 }).collect();
            let taken: BTreeSet<String> = held.iter().filter(|_| g.next() % 6 == 0).filter_map(|o| o.out_id.clone()).collect();
            let need = 1 + g.next() % 300;
            let got = XmrPayoutLane::pick_inputs(&held, need, &taken);
            let untagged = held.iter().any(|o| !o.spent && !o.frozen && o.out_id.is_none());
            let ok_out = |k: &str| held.iter().any(|o| o.out_id.as_deref() == Some(k) && !o.spent && !o.frozen && o.unlocked && !taken.contains(k));
            let elig: u64 = held.iter().filter(|o| !o.spent && !o.frozen && o.unlocked && o.out_id.as_ref().is_some_and(|k| !taken.contains(k))).map(|o| o.amount).sum();
            match &got {
                Some(s) => {
                    some += 1;
                    let sum: u64 = s.iter().map(|x| x.1).sum();
                    let minimal = s.iter().all(|x| sum - x.1 < need);
                    if untagged || s.is_empty() || sum < need || !minimal || !s.iter().all(|x| ok_out(&x.0)) {
                        bad7.push(case);
                    }
                }
                None => {
                    if !untagged && elig >= need {
                        bad7.push(case);
                    }
                }
            }
            if case < 2000 {
                let chain = Rc::new(RefCell::new(Chain::default()));
                for o in &held { chain.borrow_mut().add(o.amount); }
                chain.borrow_mut().height = 20;
                let w = WalletRpc::new(chain.clone(), 1, 1);
                let mut l = XmrPayoutLane::default();
                let dests = vec![("u".to_string(), need)];
                if let Ok((inputs, hold)) = l.round_inputs(&w, m(0x33), need, 0) {
                    tried8 += 1;
                    let want: BTreeSet<String> = inputs.iter().map(|x| x.0.clone()).collect();
//P8HOLD
                    for r in 0..6 {
                        w.turn.set(r);
                        let got: BTreeSet<String> = w.select(&dests).unwrap_or_default().into_iter().collect();
                        if got != want {
                            bad8.push(case);
                            break;
                        }
                    }
                }
            }
        }
        claim("P7", bad7.is_empty(), &format!("pick_inputs over 3000 random wallets ({some} with a set): wrong in {} {:?}", bad7.len(), &bad7[..bad7.len().min(5)]));
        claim("P8", bad8.is_empty() && tried8 > 500, &format!("with every other output held back, a build in 6 orders spends exactly the pinned outputs over {tried8} wallets: wrong in {} {:?}", bad8.len(), &bad8[..bad8.len().min(5)]));
    }
'''

P9 = r'''    {
        let mut l = XmrPayoutLane::default();
        l.pins_path = PathBuf::from("p9-pins");
        let id = m(0xAD);
        let msg = pm(set_id(&three), &[legs[0].0, legs[1].0], &[p]);
//KEEP9
        l.book.locks.insert(legs[0].0, id);
        l.book.locks.insert(legs[1].0, m(0xEE));
        l.prune_pins();
        let kept = l.pins.contains_key(&id);
        l.book.locks.remove(&legs[0].0);
        l.prune_pins();
        claim("P9", kept && !l.pins.contains_key(&id), &format!("a pin stays while one leg is locked to its round ({kept}) and leaves with the last ({})", !l.pins.contains_key(&id)));
    }
'''

STAND_IN_RPC = '''    /// SIMULATED: one output as the wallet RPC reads it (the fields the lane reads)
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct HeldOutput { pub tx_hash: String, pub amount: u64, pub spent: bool, pub out_id: Option<String>, pub frozen: bool, pub unlocked: bool }
'''
P13 = r'''    {
        let j = serde_json::json!({"transfers": [
            {"tx_hash": "a", "amount": 90u64, "spent": false, "key_image": "k1", "frozen": false},
            {"tx_hash": "b", "amount": 50u64, "spent": false, "key_image": "k2", "frozen": false, "unlocked": true},
            {"tx_hash": "c", "amount": 70u64, "spent": false, "key_image": "k3", "frozen": false, "unlocked": false}
        ]});
        let held = xmr_rpc::held_outputs_from(&j).unwrap_or_default();
        let flags: Vec<bool> = held.iter().map(|o| o.unlocked).collect();
        let pick = XmrPayoutLane::pick_inputs(&held, 40, &BTreeSet::new());
        claim("P13", flags == vec![false, true, false] && pick == Some(vec![("k2".to_string(), 50)]), &format!("an answer without the flag reads unlocked {:?} (no flag, true, false); a round of 40 pins {pick:?}", flags));
    }
'''

P14 = r'''    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        ms[2].up = false;
        let id = rid(&three);
        ms[1].w().stale.set(true);
        tick_one(&mut ms, 0, &three, poll, true, &none_lost);
        let held = ms[1].lane.slots.contains_key(&id);
        for l in &leg_ids { ms[1].lane.book.locks.remove(l); }
        tick_one(&mut ms, 1, &three, 2 * poll, false, &|_, _| true);
        claim("P14", held && !ms[1].lane.slots.contains_key(&id), &format!("A held the round's slot ({held}); the chain released its legs: the slot left at A's next poll {}", !ms[1].lane.slots.contains_key(&id)));
    }
'''

P15 = r'''    {
        let chain = fresh_chain(&[70, 70, 20]);
        chain.borrow_mut().no_change = true;
        let mut ms = mk3(&chain);
        ms[2].up = false;
        let id = rid(&three);
        run(&mut ms, &three, 0, poll, poll + XMR_PIN_GONE_MS + w3 + 20 * poll, &none_lost);
        let (once, n) = paid_once(&chain, &legs);
        let rounds = chain.borrow().log.iter().filter(|(t, _)| t.starts_with('x')).count();
        claim("P15", once && rounds == 1, &format!("the round landed and its change is not shown: past Monero's final depth and a rebuild wait, round transactions on the chain {rounds}; payments per burn {n:?}"));
    }
'''

V2CLAIMS = r'''    // N2
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk4(&chain);
        ms[3].up = false;
        let id = rid(&four);
        ms[1].w().stale.set(true);
        ms[2].w().stale.set(true);
        tick_one(&mut ms, 0, &four, poll, true, &none_lost);
        let ann = ms[0].lane.pins.get(&id).map(|q| q.msg.clone()).expect("P's announcement");
        let pinned: Vec<String> = ann.inputs.clone();
        let small = ["o2".to_string()];
        for t in pinned.iter().chain(small.iter()) { ms[0].w().set_frozen(t, true).ok(); }
        let other = ms[0].w().transfer_multisig(&ms[0].lane.pins.get(&id).map(|q| q.dests.clone()).unwrap_or_default()).unwrap_or_default();
        for t in pinned.iter().chain(small.iter()) { ms[0].w().set_frozen(t, false).ok(); }
        let mut forged = ann.clone();
        forged.build = 1;
        forged.inputs = decode(&other).0;
        forged.txset = other;
        let bytes = round_bytes(&forged).expect("encodes");
        let (ra, _) = on(&mut ms[1], &bytes);
        let (rd, _) = on(&mut ms[2], &bytes);
        let kept = (1..3).all(|i| ms[i].lane.slots.get(&id).is_some_and(|s| s.msg.build == 0) && ms[i].lane.pins.get(&id).is_some_and(|q| q.msg.inputs == pinned));
        claim("N2", !ra && !rd && kept && forged.inputs.len() == 1 && forged.inputs != pinned, &format!("a build naming {:?} (one output that covers the round alone) while the round's {pinned:?} stand: admitted by A {ra}, by D {rd}; both keep build 0 and its outputs {kept}", forged.inputs));
    }
    // N3
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk4(&chain);
        ms.push(relay_node(m(9), &four));
        ms[3].up = false;
        ms[1].w().stale.set(true);
        ms[2].w().stale.set(true);
        let id = rid(&four);
        tick_one(&mut ms, 0, &four, poll, true, &none_lost);
        let ann = ms[0].lane.pins.get(&id).map(|q| q.msg.clone()).expect("P's announcement");
        let mut forged = ann.clone();
        forged.build = 1;
        let (ins, dests, n, _, fee) = decode(&ann.txset);
        forged.txset = encode(&ins, &dests, n, &[1, 3], fee);
        forged.signers = vec![p, d];
        forged.signer_pk = d.to_vec();
        let bytes = round_bytes(&forged).expect("encodes");
        let (r_member, _) = on(&mut ms[1], &bytes);
        ms[3].up = true;
        let (r_none, _) = on(&mut ms[3], &bytes);
        let none_held = !ms[3].lane.slots.contains_key(&id);
        let (r_relay, _) = on(&mut ms[4], &bytes);
        let relay_kept = ms[4].lane.slots.get(&id).is_some_and(|s| s.msg.build == 0);
        tick_one(&mut ms, 0, &four, poll + w4, false, &|_, _| true);
        let dropped = !ms[0].lane.slots.contains_key(&id);
        let (r_prop, _) = on(&mut ms[0], &bytes);
        let prop_free = !ms[0].lane.slots.contains_key(&id);
        claim("N3", !r_member && !r_none && none_held && !r_relay && relay_kept && dropped && !r_prop && prop_free, &format!("D's set of a build P never announced: admitted by A (holding the round) {r_member}, by B (holding nothing) {r_none}, by the relay (keeping build 0: {relay_kept}) {r_relay}, by P after its stale drop ({dropped}) {r_prop}"));
    }
    // N4
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        ms[2].up = false;
        let held = ms[0].w().held_outputs().unwrap_or_default();
        let named: Vec<String> = XmrPayoutLane::pick_inputs(&held, 65, &BTreeSet::new()).unwrap_or_default().into_iter().map(|x| x.0).collect();
        for t in &named { ms[0].w().set_frozen(t, true).ok(); }
        let txset = ms[0].w().transfer_multisig(&[("u1".to_string(), 40), ("u2".to_string(), 25)]).unwrap_or_default();
        for t in &named { ms[0].w().set_frozen(t, false).ok(); }
        let mut msg = pm(set_id(&three), &leg_ids, &[p]);
        msg.txset = txset.clone();
        msg.inputs = named.clone();
        msg.signer_pk = p.to_vec();
        let spends = decode(&txset).0;
        let (admitted, _) = on(&mut ms[1], &round_bytes(&msg).expect("encodes"));
        run(&mut ms, &three, usize::MAX, poll, 4 * poll, &none_lost);
        let signed = ms[1].lane.slots.values().any(|s| s.msg.signers.len() > 1);
        let frozen_after = ms[1].w().frozen.borrow().len();
        let landed = !chain.borrow().log.is_empty();
        claim("N4", admitted && !signed && !landed && frozen_after == 0 && named != spends, &format!("P's message names {named:?}, its set spends {spends:?}: A admitted the message {admitted}, signed it {signed}, a transaction landed {landed}; outputs A holds back after {frozen_after}"));
    }
    // W1
    {
        let v1 = was::PayoutMsg { set_id: m(9), legs: vec![m(1)], txset: "ab".into(), signers: vec![m(1)], txids: vec!["t".into()], submitted: true, settled: false, signer_pk: vec![1], sig: vec![2] };
        let b1 = postcard::to_allocvec(&v1).expect("encodes");
        let mut want = pm(m(9), &[m(1)], &[m(1)]);
        want.txset = "ab".into();
        want.txids = vec!["t".into()];
        want.submitted = true;
        want.signer_pk = vec![1];
        want.sig = vec![2];
        let read = round_from(&b1).as_ref() == Some(&want);
        let same = round_bytes(&want) == Some(b1.clone());
        let mut later = want.clone();
        later.build = 3;
        later.inputs = vec!["k1".into(), "k2".into()];
        let lb = round_bytes(&later).expect("encodes");
        let trip = round_from(&lb).as_ref() == Some(&later) && later.id() == want.id();
        let dropped = chain_object::decode_exact::<was::PayoutMsg>(&lb).is_none();
        claim("W1", read && same && trip && dropped, &format!("earlier bytes read as build 0 with no outputs {read} and encode back to the same bytes {same}; a later build with outputs round-trips with the round's id {trip}; the earlier decoder drops it {dropped}"));
    }
    // W2
    {
        let v1 = was::PayoutMsg { set_id: m(9), legs: vec![m(1)], txset: "ab".into(), signers: vec![m(1)], txids: vec![], submitted: false, settled: false, signer_pk: vec![1], sig: vec![2] };
        let mut old: BTreeMap<[u8; 32], was::XmrPin> = BTreeMap::new();
        old.insert(m(0x51), was::XmrPin { msg: v1, dests: vec![("u1".into(), 40)], inputs: vec![("k1".into(), 70)], gone_since_ms: Some(5) });
        let read = pins_from(&postcard::to_allocvec(&old).expect("encodes"));
        let mut want = pm(m(9), &[m(1)], &[m(1)]);
        want.txset = "ab".into();
        want.signer_pk = vec![1];
        want.sig = vec![2];
        let ok_old = read.as_ref().and_then(|q| q.get(&m(0x51))).is_some_and(|q| q.msg == want && q.dests == vec![("u1".to_string(), 40)] && q.inputs == vec![("k1".to_string(), 70)] && q.gone_since_ms == Some(5) && q.done.is_none());
        let mut now: BTreeMap<[u8; 32], XmrPin> = BTreeMap::new();
        let mut kept = pin_lit(want.clone(), vec![("u1".into(), 40)], vec![("k1".into(), 70)]);
        kept.msg.build = 2;
        kept.msg.inputs = vec!["k1".into()];
        kept.done = Some(want.clone());
        now.insert(m(0x52), kept);
        let ok_new = pins_from(&postcard::to_allocvec(&now).expect("encodes")).as_ref() == Some(&now);
        claim("W2", ok_old && ok_new, &format!("865e2c75e's pin file reads back with its round as build 0, no outputs named, no complete set {ok_old}; this version's file round-trips {ok_new}"));
    }
'''


NEWCLAIMS = r'''    // F1
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        ms[2].up = false;
        run(&mut ms, &three, 0, poll, 4 * poll, &none_lost);
        let c = chain.borrow();
        let got = (c.recv.get("u1").copied(), c.recv.get("u2").copied());
        let tx = c.log.iter().find(|(t, _)| t.starts_with('x')).cloned();
        let spent_in: u64 = tx.as_ref().map(|(_, i)| i.iter().map(|k| c.outs.iter().find(|o| &o.0 == k).map_or(0, |o| o.1)).sum()).unwrap_or(0);
        let change: Vec<u64> = tx.as_ref().map(|(t, _)| c.outs.iter().filter(|o| &o.3 == t).map(|o| o.1).collect()).unwrap_or_default();
        let fee = tx.as_ref().and_then(|(t, _)| c.fees.get(t).copied());
        let fell = spent_in.saturating_sub(change.iter().sum::<u64>());
        drop(c);
        let (once, n) = paid_once(&chain, &legs);
        claim("F1", once && got == (Some(39), Some(24)) && fee == Some(2) && change == vec![spent_in.saturating_sub(65)] && fell == 65, &format!("owed 40 and 25, fee {fee:?}: received {got:?} (owed less each one's share); the round's change {change:?} of its {spent_in} came back in its own transaction; custody fell by {fell} (what the round owes); payments per burn {n:?}"));
    }
    // F2
    {
        let big = [(m(0x71), "u1", 400u64), (m(0x72), "u2", 250)];
        let mut res = Vec::new();
        for (fee, on_top) in [(2u64, true), (200, false), (2, false)] {
            let chain = fresh_chain(&[700, 700, 200]);
            let mut ms: Vec<Member> = three.iter().map(|x| member(&chain, *x, &three, &big)).collect();
            ms[0].w().fee.set(fee);
            ms[0].w().fee_on_top.set(on_top);
            run(&mut ms, &three, 0, poll, 6 * poll, &none_lost);
            let signed = ms[1..].iter().any(|x| x.lane.slots.values().any(|s| s.msg.signers.len() > 1));
            let landed = chain.borrow().log.len();
            res.push((fee, on_top, signed, landed));
        }
        let ok = !res[0].2 && res[0].3 == 0 && !res[1].2 && res[1].3 == 0 && res[2].2 && res[2].3 == 1;
        claim("F2", ok, &format!("(fee, paid on top, a member signed, transactions landed): {res:?} (the fee on top and the fee past the ceiling refused; the control lands)"));
    }
    // R1
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        let id = rid(&three);
        run(&mut ms, &three, 0, poll, 3 * poll, &none_lost);
        let (once, n) = paid_once(&chain, &legs);
        for x in ms.iter_mut() {
            x.lane.restart();
        }
        // the members that signed the set that landed: each recorded the round before it landed (a member that hears of it only
        // once its outputs read spent refuses it, and the chain's release needs a threshold of custodians, which its signers are)
        let signers: Vec<usize> = (0..3).filter(|i| ms[*i].lane.pins.get(&id).and_then(|q| q.done.as_ref()).is_some_and(|d| d.signers.contains(&ms[*i].id))).collect();
        let back = signers.iter().filter(|i| ms[**i].lane.slots.get(&id).is_some_and(|s| complete(&s.msg, 2))).count();
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 0, 4 * poll, 6 * poll, &none_lost);
        let right = signers.iter().all(|i| releases(&ms[*i], &id) == vec![leg_ids.clone()]);
        let gone = ms.iter().all(|x| !x.lane.slots.contains_key(&id) && !x.lane.pins.contains_key(&id));
        run(&mut ms, &three, 0, 7 * poll, 12 * poll, &none_lost);
        let after: Vec<usize> = ms.iter().map(|x| releases(x, &id).len()).collect();
        let k = threshold(3) as usize;
        claim("R1", once && signers.len() >= k && back == signers.len() && right && gone && after.iter().all(|r| *r <= 1) && after.iter().sum::<usize>() >= k, &format!("the round paid {n:?}; its {} signers (members {signers:?}, threshold {k}) restarted and read its complete set back from their files ({back}); Monero-final, each released its burns once ({right}), slots and records left ({gone}); releases per member after five more polls {after:?}", signers.len()));
    }
    // R2
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[2].up = false;
        HOLD.with(|h| h.set(true));
        run(&mut ms, &three, 0, poll, 3 * poll, &none_lost);
        let landed = round_set(&chain).is_some();
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 0, 4 * poll, 6 * poll, &none_lost);
        let queued = (0..2).all(|i| ms[i].node.release_own_pending.iter().any(|q| q.1 == id));
        let settled = (0..2).all(|i| leg_ids.iter().all(|l| !ms[i].lane.book.obligations.contains_key(l)));
        let owed_before = owed_all(&ms[..2], &leg_ids);
        let recv_settled = { let c = chain.borrow(); (c.recv.get("u1").copied(), c.recv.get("u2").copied()) };
        let names_round = |x: &Member| x.node.release_kept.iter().any(|k| k.1 == id && leg_ids.iter().all(|l| k.2.contains(l)));
        let kept_at_settle = (0..2).all(|i| names_round(&ms[i]));
        // both signers restart before the chain folds the release: each lane is new, read from its files alone (book, pins), each
        // node reads its kept releases back from its own file, and what the process held is lost (the queued releases, the
        // gathered signatures)
        for i in 0..2 {
            ms[i].lane.restart();
            let x = &mut ms[i];
            x.node.release_own_pending.clear();
            x.node.release_book.clear();
            x.node.release_kept.clear();
            x.node.release_kept_fold.clear();
            as_member(x.id);
            x.node.release_kept_load(true);
        }
        let from_file: Vec<(usize, usize, bool)> = (0..2).map(|i| (ms[i].lane.book.locks.len(), ms[i].lane.book.obligations.len(), ms[i].lane.pins.contains_key(&id))).collect();
        let kept_back = (0..2).all(|i| names_round(&ms[i]) && ms[i].node.release_own_pending.iter().any(|q| q.1 == id));
        let locks_read = from_file == vec![(0, 0, false), (0, 0, false)] && kept_at_settle && kept_back;
        // each re-reads its block window, which hands every burn the chain still owes to the lane's own intake again
        for i in 0..2 {
            let x = &mut ms[i];
            for (l, d, v) in &legs {
                x.lane.book_obligation(&x.node, *l, *v, d.to_string(), 1, 0);
            }
        }
        let amounts: Vec<Vec<Option<u64>>> = (0..2).map(|i| leg_ids.iter().map(|l| ms[i].lane.book.obligations.get(l).map(|o| o.release_atomic)).collect()).collect();
        let rebooked = amounts.iter().all(|a| a.iter().all(|o| o.is_none()));
        // a leg in each restarted custodian's book with no lock (the book a stop between its node's kept save and its own save
        // leaves, booked here by the real intake before the node's kept release is in view): the one decider, not the lock, decides
        for i in 0..2 {
            let x = &mut ms[i];
            let kept = std::mem::take(&mut x.node.release_kept);
            for (l, d, v) in &legs {
                x.lane.book_obligation(&x.node, *l, *v, d.to_string(), 1, 0);
            }
            x.node.release_kept = kept;
        }
        let held: Vec<usize> = (0..2).map(|i| leg_ids.iter().filter(|l| ms[i].lane.book.obligations.contains_key(*l) && !ms[i].lane.book.locks.contains_key(*l)).count()).collect();
        // what each restarted custodian would pay: its proposer's rule over those legs
        let payable: Vec<usize> = (0..2).map(|i| ms[i].lane.payable_legs(&ms[i].node).len()).collect();
        // B, down all along, still owes both burns in its own book and comes up while the release waits: it proposes them again,
        // and P and A, each holding the legs, judge B's round by their own `verify`
        ms[2].up = true;
        run(&mut ms, &three, 2, 7 * poll, 10 * poll, &none_lost);
        let b_proposed = ms[2].lane.slots.values().any(|s| leg_ids.iter().any(|l| s.msg.legs.contains(l)));
        let rounds_held = chain.borrow().log.iter().filter(|(x, _)| x.starts_with('x')).count();
        for i in 0..2 {
            for l in &leg_ids {
                ms[i].lane.book.obligations.remove(l);
            }
            ms[i].lane.save(); // the legs booked only for this check leave the file too
        }
        HOLD.with(|h| h.set(false));
        run(&mut ms, &three, 0, 11 * poll, 13 * poll, &none_lost);
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 0, 14 * poll, 18 * poll, &none_lost);
        let rounds = chain.borrow().log.iter().filter(|(x, _)| x.starts_with('x')).count();
        // the fold marked each kept release; the next release kept (or the next start) takes it out of the file
        let marked = (0..2).all(|i| ms[i].node.release_kept_fold.iter().any(|(k, _)| k.1 == id));
        for i in 0..2 {
            let x = &mut ms[i];
            as_member(x.id);
            if x.node.release_kept_prune() {
                x.node.release_kept_save();
            }
            x.node.release_kept.clear();
            x.node.release_kept_load(false);
        }
        let kept_left: Vec<usize> = (0..2).map(|i| ms[i].node.release_kept.len()).collect();
        let (once, n) = paid_once(&chain, &legs);
        let f = folds(&id);
        let owed_after = owed_any(&ms[..2], &leg_ids);
        let recv_end = { let c = chain.borrow(); (c.recv.get("u1").copied(), c.recv.get("u2").copied()) };
        for i in 0..2 {
            ms[i].lane.restart();
        }
        let gone = (0..2).all(|i| !ms[i].lane.pins.contains_key(&id) && leg_ids.iter().all(|l| !ms[i].lane.book.locks.contains_key(l) && !ms[i].lane.book.obligations.contains_key(l)));
        let credits = recv_settled == (Some(39), Some(24)) && recv_end == recv_settled;
        claim("R2", landed && queued && settled && owed_before && locks_read && rebooked && held == vec![2, 2] && payable == vec![0, 0] && b_proposed && rounds_held == 1 && rounds == 1 && once && credits && f == 1 && !owed_after && marked && kept_left == vec![0, 0] && gone, &format!("the round landed {landed}; ten deep, P and A settled ({settled}), queued their releases ({queued}) and kept them in their files ({kept_at_settle}), the chain still owing both burns ({owed_before}), the recipients credited {recv_settled:?}; both restarted before the chain folded it: each lane new from its files, (locks, obligations, round kept) {from_file:?}, each node's kept release of the round read back and queued for its signature again ({kept_back}); their block windows handed both burns to the lane's intake again, which booked neither: outstanding per node {amounts:?} ({rebooked}); with both legs in each book unlocked {held:?}, payable per node {payable:?}; B came up owing both and proposed them again ({b_proposed}), judged by P's and A's own verify: Monero transactions while the release waited {rounds_held}; twenty blocks on: transactions of the round {rounds}, payments per burn {n:?}, recipients {recv_end:?} ({credits}), the chain folded the release {f} time(s), no node owes them ({}), the fold marked each kept release ({marked}) and the next pass left kept per node {kept_left:?} in their files; read again from their files P and A hold no record, lock or obligation of it ({gone})", !owed_after));
    }
    // R3
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[2].up = false;
        HOLD.with(|h| h.set(true));
        run(&mut ms, &three, 0, poll, 3 * poll, &none_lost);
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 0, 4 * poll, 6 * poll, &none_lost);
        let kept = (0..2).all(|i| ms[i].node.release_kept.iter().any(|k| k.1 == id));
        // P's kept file is there and unreadable at its restart; A restarts from its own good file
        let junk = b"not a kept record".to_vec();
        std::fs::write(kept_at(ms[0].id), &junk).expect("the file is written");
        for i in 0..2 {
            ms[i].lane.restart();
            let x = &mut ms[i];
            x.node.release_own_pending.clear();
            x.node.release_book.clear();
            x.node.release_kept.clear();
            x.node.release_kept_fold.clear();
            as_member(x.id);
            x.node.release_kept_load(true);
        }
        let unread = (ms[0].node.release_kept_unread, ms[1].node.release_kept_unread);
        for i in 0..2 {
            let x = &mut ms[i];
            for (l, d, v) in &legs {
                x.lane.book_obligation(&x.node, *l, *v, d.to_string(), 1, 0);
            }
        }
        let booked: Vec<usize> = (0..2).map(|i| ms[i].lane.book.obligations.len()).collect();
        // a release P queues while its file is unreadable (a deposit key's, which no payout precedes) writes no file over it
        as_member(ms[0].id);
        ms[0].node.queue_own_release(7, [0x5a; 32], vec![[0x5a; 32]], Vec::new());
        // B, down all along and owing both, comes up and proposes them while the release waits
        ms[2].up = true;
        run(&mut ms, &three, 2, 7 * poll, 10 * poll, &none_lost);
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 2, 11 * poll, 14 * poll, &none_lost);
        let rounds = chain.borrow().log.iter().filter(|(x, _)| x.starts_with('x')).count();
        let (once, n) = paid_once(&chain, &legs);
        let left = std::fs::read(kept_at(ms[0].id)).ok() == Some(junk);
        claim("R3", kept && unread == (true, false) && booked == vec![0, 0] && rounds == 1 && once && left, &format!("P and A paid and kept the round ({kept}); P's kept file unreadable at its restart, A's read: unread (P, A) {unread:?}; their block windows handed both burns over again: booked per node {booked:?}; B came up owing both and proposed them: Monero transactions {rounds}, payments per burn {n:?}; P's unreadable file left as it was, a release queued since included ({left})"));
    }
    // R4
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[2].up = false;
        HOLD.with(|h| h.set(true));
        run(&mut ms, &three, 0, poll, 3 * poll, &none_lost);
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 0, 4 * poll, 6 * poll, &none_lost);
        let kept = (0..2).all(|i| ms[i].node.release_kept.iter().any(|k| k.1 == id));
        // both restart from a checkpoint that holds neither burn: P's checkpoint is older than its kept file (tip 900 against
        // the file's 1000, the burns not yet applied there), A's is at the file's tip (so its burns folded before it was written)
        let mut back = Vec::new();
        for i in 0..2 {
            ms[i].lane.restart();
            let x = &mut ms[i];
            x.node.release_own_pending.clear();
            x.node.release_book.clear();
            x.node.release_kept.clear();
            x.node.release_kept_fold.clear();
            for (l, _, _) in &legs {
                x.node.peg.spent_burns.remove(l);
            }
            TIP.with(|t| t.set(if i == 0 { 900 } else { 1_000 }));
            as_member(x.id);
            x.node.release_kept_load(true);
            back.push(x.node.release_kept.len());
        }
        TIP.with(|t| t.set(1_000));
        // P follows the chain again: the burns apply once more and its block window hands them to the intake
        let x = &mut ms[0];
        for (l, _, _) in &legs {
            x.node.peg.spent_burns.insert(*l);
        }
        for (l, d, v) in &legs {
            x.lane.book_obligation(&x.node, *l, *v, d.to_string(), 1, 0);
        }
        let booked = x.lane.book.obligations.len();
        let payable = x.lane.payable_legs(&x.node).len();
        claim("R4", kept && back == vec![1, 0] && booked == 0 && payable == 0, &format!("P and A paid and kept the round ({kept}); restarted from checkpoints holding neither burn, kept per node (P older than its file, A at its tip) {back:?}; P follows the chain, the burns apply again and its block window hands both to the intake: booked {booked}, payable {payable}"));
    }
    // T1
    {
        let chain = fresh_chain(&[70, 70, 20, 30]);
        let early = chain.borrow_mut().submit(&["o3".to_string()], &[("old".to_string(), 30)]).expect("an earlier payout lands");
        chain.borrow_mut().height += 10;
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[1].w().stale.set(true);
        ms[2].w().stale.set(true);
        tick_one(&mut ms, 0, &three, poll, true, &none_lost);
        let ann = ms[0].lane.slots.get(&id).map(|s| s.msg.clone()).expect("P's round");
        let (ins, dests, n, _, fee) = decode(&ann.txset);
        let mut forged = ann.clone();
        forged.txset = encode(&ins, &dests, n, &[1, 4], fee);
        forged.signers = vec![p, b];
        forged.txids = vec![early.clone()];
        forged.submitted = true;
        forged.signer_pk = b.to_vec();
        let bytes = round_bytes(&forged).expect("encodes");
        let took = (0..2).map(|i| on(&mut ms[i], &bytes).0).collect::<Vec<bool>>();
        ms[1].w().stale.set(false);
        ms[2].w().stale.set(false);
        ms[2].up = false;
        run(&mut ms, &three, usize::MAX, 2 * poll, 2 * poll, &none_lost);
        let early_rel = releases(&ms[0], &id).len() + releases(&ms[1], &id).len();
        let (f_early, owed_early, pays_early) = (folds(&id), owed_all(&ms, &leg_ids), paid_once(&chain, &legs).1);
        let landed = round_set(&chain).is_some();
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, usize::MAX, 3 * poll, 4 * poll, &none_lost);
        let later = (releases(&ms[0], &id), releases(&ms[1], &id));
        let (once, pays) = paid_once(&chain, &legs);
        let (f_late, owed_late) = (folds(&id), owed_any(&ms, &leg_ids));
        claim("T1", took == vec![true, true] && early_rel == 0 && f_early == 0 && owed_early && landed && once && later.0 == vec![leg_ids.clone()] && later.1 == vec![leg_ids.clone()] && f_late == 1 && !owed_late, &format!("B's complete set names the earlier payout {early} (ten deep), admitted by P and A {took:?}: before ten more blocks, releases signed {early_rel}, releases the chain folded {f_early}, every node still owing both burns {owed_early}, payments per burn {pays_early:?}; it landed from their relay {landed}; Monero-final, P and A signed once ({}, {}), the chain folded {f_late} and no node owes them ({}); payments per burn {pays:?}", later.0.len(), later.1.len(), !owed_late));
    }
    // T3
    {
        let chain = fresh_chain(&[65, 30, 20]);
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[2].up = false;
        run(&mut ms, &three, 0, poll, 3 * poll, &none_lost);
        let exact = ms[0].lane.pins.get(&id).is_some_and(|q| q.inputs.iter().map(|x| x.1).sum::<u64>() == 65);
        let landed = round_set(&chain).is_some();
        let shallow = releases(&ms[0], &id).len() + releases(&ms[1], &id).len();
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 0, 4 * poll, 5 * poll, &none_lost);
        let deep = (releases(&ms[0], &id).len(), releases(&ms[1], &id).len());
        let (once, n) = paid_once(&chain, &legs);
        claim("T3", exact && landed && once && shallow == 0 && deep == (1, 1), &format!("a round whose outputs cover it exactly (no change: {exact}) landed {landed}: releases while its transaction is under Monero's final depth {shallow}; ten deep, P and A released once {deep:?}; payments per burn {n:?}"));
    }
    // T4
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[2].up = false;
        for i in 0..2 {
            ms[i].w().fail_submit.set(1000);
        }
        run(&mut ms, &three, 0, poll, 2 * poll, &none_lost);
        let done = (0..2).all(|i| ms[i].lane.slots.get(&id).is_some_and(|s| complete(&s.msg, 2)));
        let ins: Vec<String> = ms[0].lane.pins.get(&id).map(|q| q.inputs.iter().map(|x| x.0.clone()).collect()).unwrap_or_default();
        let other = chain.borrow_mut().submit(&ins, &[("u9".to_string(), 60)]).is_ok();
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 0, 3 * poll, 4 * poll, &none_lost);
        let rel = releases(&ms[0], &id).len() + releases(&ms[1], &id).len();
        claim("T4", done && other && rel == 0 && round_set(&chain).is_none(), &format!("P and A held the round's complete set, unrelayed ({done}); another transaction spent its outputs ({other}) and is ten deep: releases {rel}"));
    }
    // T5
    {
        let chain = fresh_chain(&[70, 70, 20, 30]);
        let early = chain.borrow_mut().submit(&["o3".to_string()], &[("old".to_string(), 25)]).expect("an earlier payout lands");
        chain.borrow_mut().height += 10;
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[2].up = false;
        for i in 0..2 {
            ms[i].w().fail_submit.set(1000);
        }
        run(&mut ms, &three, 0, poll, 3 * poll, &none_lost);
        let change = ms[0].lane.pins.get(&id).map(|q| q.inputs.iter().map(|x| x.1).sum::<u64>().saturating_sub(65));
        let twin = chain.borrow().outs.iter().any(|o| o.3 == early && Some(o.1) == change);
        let unpaid = releases(&ms[0], &id).len() + releases(&ms[1], &id).len();
        for i in 0..2 {
            ms[i].w().fail_submit.set(0);
        }
        run(&mut ms, &three, 0, 4 * poll, 5 * poll, &none_lost);
        chain.borrow_mut().height += 10;
        run(&mut ms, &three, 0, 6 * poll, 7 * poll, &none_lost);
        let paid = (releases(&ms[0], &id).len(), releases(&ms[1], &id).len());
        let (once, n) = paid_once(&chain, &legs);
        claim("T5", twin && unpaid == 0 && once && paid == (1, 1), &format!("an earlier payout {early}, ten deep, left this wallet an output of the round's own change {change:?} ({twin}): releases while the round's outputs stand {unpaid}; relayed, landed and ten deep, P and A released once {paid:?}; payments per burn {n:?}"));
    }
'''
T2 = r'''    // T2
    {
        let chain = fresh_chain(&[70, 70, 20]);
        let mut ms = mk3(&chain);
        let id = rid(&three);
        ms[1].w().stale.set(true);
        ms[2].w().stale.set(true);
        tick_one(&mut ms, 0, &three, poll, true, &none_lost);
        let held_in = ms[1].lane.pins.get(&id).map(|q| q.msg.inputs.clone()).unwrap_or_default();
        let other = m(0x73);
        for x in ms.iter_mut() {
            x.node.peg.spent_burns.insert(other);
            x.lane.book_obligation(&x.node, other, 60, "u3".into(), 1, 0);
        }
        let mut o = pm(set_id(&three), &[other], &[p]);
        o.txset = encode(&held_in, &after_fee(&[("u3".to_string(), 60)], 2, false), 77, &[1], 2);
        o.inputs = held_in.clone();
        o.signer_pk = p.to_vec();
        let (admitted, _) = on(&mut ms[1], &round_bytes(&o).expect("encodes"));
        claim("T2", !held_in.is_empty() && !admitted, &format!("another round's announcement naming {held_in:?}, which the recorded round holds: admitted by A {admitted}"));
    }
'''

ABSENT_V2 = ''.join(f'    claim("{c}", false, "the round\'s build and named outputs absent in this revision");\n' for c in ('N2', 'N3', 'N4', 'W1', 'W2'))
ARCHIVES = dict(fw.ARCHIVES, serde_json=('libserde_json-63dd260d21f32af9.rlib', 'fa82ebe2a07b72da'))
KEPT_ABSENT = """    /// ABSENT in this revision: no kept release, the chain's owed book alone
    pub fn payout_owed_here(&self, nf: &[u8; 32]) -> bool { self.peg.release_pending(nf) }
    pub fn release_kept_load(&mut self, _restored: bool) {}
    fn release_kept_prune(&mut self) -> bool { false }
    fn release_kept_save(&self) {}
"""
METHODS = ('next_signer', 'signing_rank', 'rebuild_wait_ms', 'propose_round', 'payable_legs', 'pick_inputs', 'pin_now', 'round_inputs',
           'keep_pin', 'keep_round', 'watch_pin', 'pin_dead', 'hold_back', 'let_go', 'inputs_ok', 'sign_held', 'sign_waiting',
           'relay_complete', 'watch_pins', 'broadcast', 'on_payout', 'save_pins', 'paid_out', 'all_final', 'look_at', 'spent_final', 'round_paid', 'save', 'book_obligation')
MSG_RE = r'^#\[derive\(Clone, Debug, PartialEq, Eq, Serialize, Deserialize\)\]\npub struct PayoutMsg \{\n.*?^\}\n'
PIN_RE = r'^#\[derive\(Clone, Debug, PartialEq, Eq, Serialize, Deserialize\)\]\npub struct XmrPin \{\n.*?^\}\n'


def build(rev, sabotage=''):
    xp = fw.src(rev, NODE + 'xmr_payout.rs')
    xc = fw.src(rev, NODE + 'xmr_custody.rs')
    xw = fw.src(rev, NODE + 'xmr_watch.rs')
    xr = fw.src(rev, NODE + 'xmr_rpc.rs')
    xo = fw.src(rev, NODE + 'chain_object.rs')
    ks = fw.src(rev, NODE + 'keystore.rs')
    pg = fw.src(rev, NODE + 'peg.rs')
    bp = fw.src(rev, NODE + 'btc_payout.rs')
    nd = fw.src(rev, NODE + 'node.rs')
    rc = fw.src(rev, NODE + 'release_confirm_tx.rs')
    pa = fw.src(rev, NODE + 'params.rs')
    bc = fw.src(rev, NODE + 'bridge_credit_tx.rs')
    ps = fw.src(rev, NODE + 'psm.rs')
    was = fw.src(WAS_REV, NODE + 'xmr_payout.rs')
    opt = fw.optional
    held_struct = fw.grab(xr, r'^#\[derive\(Clone, Debug, PartialEq, Eq\)\]\npub struct HeldOutput \{\n.*?^\}\n', 'HeldOutput')
    real_rpc = 'pub unlocked: bool' in held_struct
    recipient = fw.grab(xr, r'^#\[derive\(Clone, Debug, PartialEq, Eq\)\]\npub struct Recipient \{\n.*?^\}\n', 'Recipient')
    rpc = ('    use serde_json::Value;\n' + held_struct + fw.top_fn(xr, 'field_u64') + fw.top_fn(xr, 'field_str') + fw.top_fn(xr, 'held_outputs_from').replace('fn held_outputs_from', 'pub fn held_outputs_from', 1)) if real_rpc else STAND_IN_RPC
    rpc += recipient
    tick = fw.method(xp, 'tick')
    new = fw.method(xp, 'new')
    verify = fw.method(xp, 'verify')
    settle = fw.method(xp, 'settle')
    fold = fw.src(rev, NODE + 'node/fold.rs') if 'node.payout_release_final(' in settle else ''
    pin_type = opt(fw.grab, xp, PIN_RE, 'XmrPin')
    if not pin_type:
        pin_type = '/// ABSENT in this revision: a stand-in so the lane has the field\n#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]\npub struct XmrPin { pub msg: PayoutMsg, pub dests: Vec<(String, u64)>, pub inputs: Vec<(String, u64)>, pub gone_since_ms: Option<u64> }\n'
    methods = {n: opt(fw.method, xp, n) for n in METHODS}
    v2 = bool(methods['sign_held'])
    news = bool(methods['pick_inputs'] and methods['pin_now'] and methods['round_inputs'])
    prune = opt(fw.grab, tick, r'^        let \(pinned, locks\) = \(self\.pins\.len\(\), &self\.book\.locks\);\n.*?^        \}\n', 'pin prune')
    restore = opt(fw.grab, new, r'^        let slots = pins\.iter\(\).*?;\n', 'slot restore')
    loadpins = opt(fw.grab, new, r'^        let pins: BTreeMap<\[u8; 32\], XmrPin> = crate::keystore::read_key_file\(&pins_path\).*?;\n', 'pin load')
    at = tick.find('        let again = self.pins.iter().find(')
    if at < 0:
        at = tick.index('        let legs = self.payable_legs(node);\n')
    propose_pass = tick[at:-len('    }\n')]
    has_done = 'pub done: Option<PayoutMsg>' in pin_type
    consts = ''.join(opt(fw.grab, xp, rf'^const {c}: \w+ = .*?;\n', c) for c in ('XMR_SKIP_MS', 'XMR_INPUTS_MAX'))
    wire = ''.join(opt(fw.top_fn, xp, n) for n in ('round_bytes', 'round_from', 'complete', 'supersedes'))
    pins_from = (opt(fw.grab, xp, r'^type MsgWas = .*?;\n', 'MsgWas') + opt(fw.grab, xp, r'^type PinWas = .*?;\n', 'PinWas') + opt(fw.top_fn, xp, 'pins_from'))
    if v2:
        hold8 = ('                    let tags: Vec<String> = inputs.iter().map(|x| x.0.clone()).collect();\n'
                 '                    XmrPayoutLane::hold_back(&w, &hold, &tags).ok();\n')
        keep9 = '        l.keep_round(id, &msg, 2, &[("u1".to_string(), 40), ("u2".to_string(), 25)], &[("k1".to_string(), 70)]);\n'
    else:
        hold8 = '                    for k in &hold { w.set_frozen(k, true).ok(); }\n'
        keep9 = '        l.keep_pin(id, &msg, &[("u1".to_string(), 40), ("u2".to_string(), 25)], vec![("k1".to_string(), 70)]);\n'
    parts = {
        '//DECODE\n': fw.grab(xo, r'^pub fn decode_exact<.*?^}\n', 'decode_exact'),
        '//SPENDLOCK\n': fw.grab(xw, r'^pub const XMR_SPEND_LOCK_BLOCKS: u64 = .*?;\n', 'XMR_SPEND_LOCK_BLOCKS'),
        '//RPC\n': rpc,
        '//THRESH\n': fw.top_fn(xc, 'threshold'),
        '//SETID\n': fw.top_fn(xc, 'set_id'),
        '//POLLS\n': fw.grab(xp, r'^(?:pub )?const XMR_PROPOSAL_REBUILD_POLLS: u64 = .*?;\n', 'XMR_PROPOSAL_REBUILD_POLLS'),
        '//LEGSMAX\n': fw.grab(xp, r'^pub const XMR_LEGS_MAX: usize = .*?;\n', 'XMR_LEGS_MAX'),
        '//GONE\n': opt(fw.grab, xp, r'^const XMR_PIN_GONE_MS: u64 = .*?;\n', 'XMR_PIN_GONE_MS') or 'const XMR_PIN_GONE_MS: u64 = 1_200_000; // ABSENT in this revision\n',
        '//CONSTS\n': consts,
        '//MSG\n': fw.grab(xp, MSG_RE, 'PayoutMsg'),
        '//ID\n': fw.grab(xp, r'^impl PayoutMsg \{\n.*?(?=^    fn statement)', 'PayoutMsg::id'),
        '//ROUNDID\n': opt(fw.top_fn, xp, 'round_id'),
        '//WIRE\n': wire,
        '//UNIXNOW\n': opt(fw.top_fn, xp, 'unix_now_ms'),
        '//BUILD\n': fw.grab(xp, r"^pub enum Build<'a> \{\n.*?^\}\n", 'Build'),
        '//PINTYPE\n': pin_type,
        '//PINSFROM\n': pins_from,
        '//PINNOW_ENUM\n': opt(fw.grab, xp, r'^/// ⛔ A-F366 — what a pinned round.*?^enum PinNow \{\n.*?^\}\n', 'PinNow'),
        '//WAS\n': fw.grab(was, MSG_RE, 'PayoutMsg of 865e2c75e') + fw.grab(was, PIN_RE, 'XmrPin of 865e2c75e'),
        '//METHODS\n': ''.join(methods.values()),
        '//VERIFY\n': verify,
        '//SETTLE\n': settle,
        '//FEEOK\n': fw.method(xp, 'fee_ok'),
        '//SDL\n': fw.method(xp, 'settle_deposit_legs'),
        '//KEYSTORE\n': 'const PASSWORD_FILE_ENV: &str = "unused";\n' + fw.top_fn(ks, 'locked') + fw.top_fn(ks, 'read_key_file_with') + fw.top_fn(ks, 'write_key_file_with'),
        '//COINXMR\n': fw.grab(pg, r'^pub const COIN_XMR_ASSET_ID: u32 = .*?;\n', 'COIN_XMR_ASSET_ID'),
        '//BTCFEE\n': fw.grab(bp, r'^pub const FEE_CEIL_MULTIPLE: u64 = .*?;\n', 'FEE_CEIL_MULTIPLE'),
        '//DAGW\n': fw.grab(pa, r'^pub const DAG_WIDTH_CEILING: usize = .*?;\n', 'DAG_WIDTH_CEILING'),
        '//MINTATT\n': fw.grab(ps, r'^#\[derive\(Clone, Debug, PartialEq, Eq\)\]\npub struct MintAttestor \{\n.*?^\}\n', 'MintAttestor'),
        '//MAXCRED\n': fw.grab(bc, r'^pub const MAX_CREDIT_ATTESTORS: usize = .*?;\n', 'MAX_CREDIT_ATTESTORS'),
        '//RCT\n': (fw.grab(rc, r'^pub const MAX_RELEASED: usize = .*?;\n', 'MAX_RELEASED') + fw.grab(rc, r'^pub const MAX_RELEASE_ATTESTORS: usize = .*?;\n', 'MAX_RELEASE_ATTESTORS')
                     + fw.grab(rc, r'^#\[derive\(Clone, Debug, PartialEq, Eq, Serialize, Deserialize\)\]\npub struct ReleaseConfirmTx \{\n.*?^\}\n', 'ReleaseConfirmTx')
                     + fw.grab(rc, r'^#\[derive\(Clone, Debug, PartialEq, Eq, Serialize, Deserialize\)\]\npub struct ReleaseSig \{\n.*?^\}\n', 'ReleaseSig')
                     + fw.top_fn(rc, 'release_statement')),
        '//VLBIT\n': fw.grab(pg, r'^pub const VAULT_LEDGER_BIT: u32 = .*?;\n', 'VAULT_LEDGER_BIT') + fw.top_fn(pg, 'ledger_vault'),
        '//PEGM\n': ''.join(fw.method(pg, n) for n in ('release_pending', 'release_confirm', 'burn_signed', 'is_burned', 'deposit_minted', 'mark_released')),
        '//SROBS\n': fw.method(fw.src(rev, NODE + 'node/ingest.rs'), 'settle_reserve_release_observed'),
        '//RELOUT\n': fw.grab(nd, r'^#\[derive\(Debug, Clone, Copy, PartialEq, Eq\)\]\npub enum ReleaseOutcome \{\n.*?^\}\n', 'ReleaseOutcome'),
        '//PEER_RELEASE\n': ''.join(fw.method(fold, n) for n in ('rewind_window_floor', 'payout_release_final')) if fold else '',
        '//RBMAX\n': fw.grab(nd, r'^    pub const RELEASE_BOOK_MAX: usize = .*?;\n', 'RELEASE_BOOK_MAX'),
        '//NODEREL\n': ''.join(fw.method(nd, n) for n in ('queue_own_release', 'own_release_sig', 'release_sig_ingest', 'release_ready_to_frame', 'apply_release_confirm')),
        '//NODEKEPT\n': ''.join(opt(fw.method, nd, n) for n in ('payout_owed_here', 'release_kept_load', 'release_kept_prune', 'release_kept_save', 'release_folded_here')) or KEPT_ABSENT,
        '//FEECEIL\n': fw.grab(xp, r'^pub const XMR_FEE_CEIL_MULTIPLE: u64 = .*?;\n', 'XMR_FEE_CEIL_MULTIPLE'),
        '//ROUNDOUT\n': opt(fw.grab, xp, r'^/// ⛔ A-F373 — what this node.*?^enum RoundOut \{\n.*?^\}\n', 'RoundOut') + opt(fw.grab, xp, r'^/// ⛔ A-F374 — how far back.*?^const XMR_SENT_LOOKBACK_BLOCKS: u64 = .*?;\n', 'lookback'),
        '//NEWCLAIMS\n': NEWCLAIMS + (T2 if v2 else '    claim("T2", false, "the round\'s named outputs absent in this revision");\n'),
        '//PRUNE\n': prune,
        '//BOOKTYPES\n': fw.grab(xp, r'^#\[derive\([^\n]*\)\]\npub struct XmrObligation \{\n.*?^\}\n', 'XmrObligation') + fw.grab(xp, r'^#\[derive\([^\n]*\)\]\npub struct XmrBook \{\n.*?^\}\n', 'XmrBook'),
        '//LOADBOOK\n': fw.grab(new, r'^        let book = match crate::keystore::read_key_file\(&book_path\) \{\n.*?^        \};\n', 'book load'),
        '//LOCKPRUNE\n': opt(fw.grab, tick, r'^        let here = node\.vault_here\(\);\n.*?^        if self\.book\.locks\.len\(\) != before \{\n            self\.save\(\);\n        \}\n', 'lock retention'),
        '//SLOTPRUNE\n': opt(fw.grab, tick, r'^        // and a round of this set none of whose legs.*?^        self\.slots\.retain\(.*?\);\n', 'slot prune'),
        '//WATCH\n': opt(fw.grab, tick, r'^        self\.watch_pins\(rpc, now_ms\);\n', 'pin watch'),
        '//STALE\n': fw.grab(tick, r'^        let (?:k = threshold\(members\.len\(\)\) as usize|wait = Self::rebuild_wait_ms\(members\.len\(\), k\));\n        let stale: .*?^        for id in stale \{\n.*?^        \}\n', 'stale rebuild'),
        '//RELAYSIGN\n': opt(fw.grab, tick, r'^        out\.extend\(self\.relay_complete\(.*?;\n        out\.extend\(self\.sign_waiting\(.*?;\n', 'relay and signing calls'),
        '//RESEND\n': fw.grab(tick, r'^        // re-send what is in flight.*?^        \}\n', 're-send'),
        '//PROPOSE_PASS\n': propose_pass,
        '//PRUNE9\n': prune,
        '//LOADPINS\n': loadpins or '        let pins: BTreeMap<[u8; 32], XmrPin> = BTreeMap::new();\n',
        '//RESTORE\n': restore or '        let slots: BTreeMap<[u8; 32], Slot> = BTreeMap::new();\n',
        '//PMEXTRA\n': ', build: 0, inputs: Vec::new()\n' if v2 else '\n',
        '//PINEXTRA\n': ', done: None\n' if has_done else '\n',
        '//BUILDOF\n': '    m.build\n' if v2 else '    0\n',
        '//WAITFN\n': '    XmrPayoutLane::rebuild_wait_ms(n, k)\n' if methods['rebuild_wait_ms'] else '    XMR_PROPOSAL_REBUILD_POLLS * XMR_PAYOUT_POLL_MS\n',
        '//P5\n': P5 if news else '    claim("P5", false, "pin_now absent in this revision");\n',
        '//P7P8\n': (P7P8.replace('//P8HOLD\n', hold8)) if news else '    claim("P7", false, "pick_inputs absent in this revision");\n    claim("P8", false, "round_inputs absent in this revision");\n',
        '//P9\n': P9.replace('//KEEP9\n', keep9) if (news and prune) else '    claim("P9", false, "the pin prune absent in this revision");\n',
        '//P13\n': P13 if (news and real_rpc) else '    claim("P13", false, "the unlocked flag absent in this revision");\n',
        '//P14\n': P14,
        '//P15\n': P15,
        '//V2CLAIMS\n': V2CLAIMS if v2 else ABSENT_V2,
    }
    prog = PRELUDE
    for k, v in parts.items():
        assert prog.count(k) == 1, k
        prog = prog.replace(k, v)
    for pair in filter(None, sabotage.split('|||')):
        a, b = pair.split('=>>')
        if a not in prog:
            raise SystemExit(f'sabotage text not found: {a!r}')
        prog = prog.replace(a, b, 1)
    return prog


def run(rev='WORK', sabotage=''):
    t0 = time.monotonic()
    externs = []
    for name in ('blake3', 'serde', 'postcard', 'serde_json'):
        file, digest = ARCHIVES[name]
        pth = fw.PIN / file
        if hashlib.sha256(pth.read_bytes()).hexdigest()[:16] != digest:
            print(f'the {name} archive is not the pinned one')
            return 2
        externs += ['--extern', f'{name}={pth}']
    peer_only = sabotage == '--peer-settlement'
    prog = build(rev, '' if peer_only else sabotage)
    if peer_only:
        prog = prog[:prog.index('fn main() {')] + 'fn main() { peer_settlement(); std::process::exit(unsafe { FAILS } as i32); }'
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'x.rs').write_text(prog)
        opt = [] if peer_only else ['-O']
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', *opt, '-L', 'dependency=' + str(fw.PIN), *externs, 'x.rs', '-o', 'x'], cwd=tmp, capture_output=True, text=True, timeout=30 if peer_only else 240)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->') or l.lstrip().startswith('|'))[:8000])
            return 2
        r = subprocess.run(['./x'], cwd=tmp, capture_output=True, text=True, timeout=120)
        print(r.stdout, end='')
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t0) * 1000)} ms (Monero chain, wallets and daemon fee, mesh, node, deposits and signatures SIMULATED; files real)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
