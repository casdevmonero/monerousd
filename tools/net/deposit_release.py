#!/usr/bin/env python3
# Copyright (c) 2026, The MoneroUSD Protocol
# SPDX-License-Identifier: Apache-2.0
"""A-F351: AN ETHER OR SOL DEPOSIT'S TWO CHAIN ENTRIES LEAVE AT ITS SWEEP, isolated, from the lane's sweep to the chain's release.

Every bridge PegIn puts the deposit's id in the minted book (`confidential_deposit_ids`, the replay guard) and its release key in the
owed book (`spent_burns`, `PegLedger::authorize_deposit_release`). Bitcoin's lane names both in a release at its sweep and Monero's at
its own; the ether and SOL lanes dropped a swept deposit from their own books only, so both entries stayed on every node for good.
The fix: the lane keeps each deposit its own source showed swept for good in a sibling file (`node_files::SweptDeposits`, written
before the book drops it), names it each poll in its own release (`Node::queue_deposit_swept`, the one decider of what a swept
deposit's release names: `Node::deposit_swept_release`) until the chain holds neither entry; the release's apply makes every node
forget its last reading of that address (`eth_watch`/`sol_watch::retire_deposit_id`), because a reading never falls below what the
address once showed and would otherwise vouch for a second mint once the id left the replay guard. And the mint's apply retires the
deposit's watch through one dispatcher by kind (`AddressKind::retire`), which reaches the Zcash watcher the hand-written list missed.

Extracted byte for byte from the revision: `deposit_release_key`, `deposit_id_for_reserve_address`, `PegLedger::authorize_deposit_release`,
`release_pending`, `deposit_minted`, `release_confirm` (peg.rs); `Node::RELEASE_BOOK_MAX`, `queue_own_release`, `deposit_swept_release`,
`queue_deposit_swept`, `apply_release_confirm`, and the mint apply's watch retirement (node.rs); `SweptDeposits` (node_files.rs);
`decode_exact` (chain_object.rs); the ether lane's `prune_swept` and `release_swept` (eth_payout.rs); the SOL lane's `keep_cost`,
`drop_swept` and `release_swept` (sol_payout.rs); the ether and SOL watchers' cache, `key_of`, `watch_issued_reserve`,
`retire_reserve_watch`, `retire_deposit_id`, `confirmed_pending_cached`, `reading` (eth_watch.rs, sol_watch.rs); `AddressKind::retire`
(deposit_watch.rs, formerly bridge_assets.rs). A revision without one of these runs the stand-in its own code amounts to (no swept file, no release, no
retirement by id, the four hand-named retirements). SIMULATED: the custody keystore (an in-memory disk that can refuse writes, so a
restart re-opens what was written), the vault's signatures (two of its three seats over the statement), the two foreign chains'
readings, the address texts (an EIP-55-like checksum spelling; Solana's Base58 is a bijection on 32 bytes, stood in by hex), the
Bitcoin, Monero and Zcash watchers (each records what it was told to retire), and `by_address` (by prefix).

  K1 one release key per deposit, never its id
  E1 ether: swept for good -> kept beside the book, the row dropped, the release (key, [key], [id]) queued, applied: both entries gone,
     the file empties and nothing more is queued
  E2 ether: an address with value still at it, or with no forwarder standing, is not swept: nothing kept, nothing queued
  E3 ether: a sweep whose id cannot be written keeps its row, and is kept on the next poll that can write
  E4 ether: a restart between the sweep and the release re-opens the file and releases the deposit
  E5 ether: a release lost before it was framed (the queue lost, a signature never gathered) is queued again the next poll
  S1 SOL: a sweep that landed final (whoever sent it) is kept, dropped from the book and released; applied, both entries gone
  S2 SOL: a failed sweep or an unknown tag drops and keeps nothing
  S3 SOL: a restart between the sweep and the release re-opens the file and releases the deposit
  W1 ether: once the release is applied the attestor's reading of the address is forgotten, so a second request there reads what the
     address holds (0) and cannot be attested; another deposit's reading stays
  W2 SOL: the same, and money sent to the account after the sweep reads as that money alone
  Q1 a swept deposit's release never takes a payout release's room: queued only while the node's own queue is under half full
  Q2 the release names only what the chain owes: key and id, key alone, id alone, or nothing
  R1 the chain's release door still refuses a swept id never minted and a release under two thirds; nothing moves
  F1 a swept file that does not read (an error other than its absence) is never written over: the new sweep's row stays booked;
     once it reads, the release it owed and the new one are both named and applied (Codex REVIEW f5211088a56bdf4f)
  F2 damaged bytes (a cut file) keep every whole id, named and applied, and are kept aside before the file is written whole again
  F3 damaged bytes whose aside copy is refused stay unread: their owed id is still asked, and nothing is written over them
  Z1 the mint's apply retires the deposit's watch in its own coin's watcher, for every coin, Zcash included
  Z2 Zcash: a deposit minted to a replaced key still inside its window is neither kept nor released; the door still takes it
  Z3 Zcash: once the window closes, every deposit minted to that key (several notes to one address once; a hand-over's and a late
     deposit's name nothing) is released and applied, and the door refuses its address: no second mint
  Z4 Zcash: a deposit not kept (a refused write) holds that key's retire and asks nothing; once kept, the retire is free
  Z5 Zcash: a closed key's view that does not answer holds its retire; so does a list that leaves any note's address out (an older
     zec-light), with nothing asked for the deposit it hid; the next whole view keeps that deposit, asks its release, frees the retire
  Z6 Zcash: after the key retired, a kept deposit is still named and its release applied
  SR the SOL lane's three sweep sites go through drop_swept; the ether lane's settle and the SOL lane's cost step release;
     the ZEC lane holds a closed key's retire; asked with addresses: true (and only then), zec-light and the Zcash simulator name
     each note's address as vault_address does
"""
import hashlib
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANE = str(HERE.parents[1])
NODE = 'monerousd-node-zkdag/src/'
FILES = {'peg': NODE + 'peg.rs', 'node': NODE + 'node.rs', 'files': NODE + 'node_files.rs', 'obj': NODE + 'chain_object.rs',
         'eth': NODE + 'eth_payout.rs', 'sol': NODE + 'sol_payout.rs', 'ethw': NODE + 'eth_watch.rs', 'solw': NODE + 'sol_watch.rs',
         'assets': NODE + 'bridge_assets.rs', 'zec': NODE + 'zec_payout.rs', 'value': NODE + 'node/value.rs',
         'light': 'monerousd-zec-light/src/main.rs', 'zsim': NODE + 'harness/zec_sim.rs'}
PIN = Path.home() / '.cargo-targets/speed5-tests-cov/pin/deps'
ARCHIVES = {
    'postcard': ('libpostcard-03669cb213008880.rlib', '2821253f71d0eebe'),
    'serde': ('libserde-fcc74e5b14a52b0f.rlib', '33b18ee2ba52c6e7'),
    'blake3': ('libblake3-085a4d32eca70f17.rlib', '7e67ad59d502f9af'),
    'serde_json': ('libserde_json-63dd260d21f32af9.rlib', 'fa82ebe2a07b72da'),
}


def grab(text, pattern, what):
    m = re.search(pattern, text, re.M | re.S)
    if not m:
        raise ValueError(f'no {what}')
    return m.group(0)


def src(rev, path):
    if rev == 'WORK':
        return Path(LANE, path).read_text()
    return subprocess.check_output(['git', '-C', LANE, 'show', f'{rev}:{path}'], text=True, timeout=10)


def top_fn(text, name):
    return grab(text, r'^(?:pub(?:\(crate\))? )?fn ' + re.escape(name) + r'(?:<.*?>)?\(.*?^}\n', name)


def method(text, name):
    return grab(text, r'^    (?:pub )?fn ' + re.escape(name) + r'\(.*?^    }\n', name)


def optional(f, *a):
    try:
        return f(*a)
    except ValueError:
        return ''


PRELUDE = r'''#![allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

thread_local! {
    /// SIMULATED: the custody keystore's files (a restart re-opens what was written), and a switch that refuses every write
    static DISK: RefCell<BTreeMap<PathBuf, Vec<u8>>> = RefCell::new(BTreeMap::new());
    static FAIL_WRITES: RefCell<bool> = RefCell::new(false);
    /// SIMULATED: a read error other than absence (EIO, a sealed file under a missing passphrase), and a write refused for one file
    static FAIL_READS: RefCell<bool> = RefCell::new(false);
    static REFUSE_SUFFIX: RefCell<&'static str> = RefCell::new("");
    /// SIMULATED: what the Bitcoin, Monero and Zcash watchers were told to retire
    static RETIRED: RefCell<Vec<(&'static str, String)>> = RefCell::new(Vec::new());
}

mod keystore {
    pub fn read_key_file(p: &std::path::Path) -> std::io::Result<Vec<u8>> {
        if super::FAIL_READS.with(|f| *f.borrow()) {
            return Err(std::io::Error::other("SIMULATED: the disk does not read"));
        }
        super::DISK.with(|d| d.borrow().get(p).cloned()).ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
    }
    pub fn write_key_file(p: &std::path::Path, b: &[u8]) -> std::io::Result<()> {
        let refused = super::REFUSE_SUFFIX.with(|s| { let s = *s.borrow(); !s.is_empty() && p.to_string_lossy().ends_with(s) });
        if super::FAIL_WRITES.with(|f| *f.borrow()) || refused {
            return Err(std::io::Error::other("SIMULATED: the disk refuses the write"));
        }
        super::DISK.with(|d| d.borrow_mut().insert(p.to_path_buf(), b.to_vec()));
        Ok(())
    }
}

mod chain_object {
//DECODE_EXACT
}

mod params {
    pub fn canon_live() -> bool { true }
}

mod pqauth {
    pub trait PqVerifier {}
    pub struct Ver;
    impl PqVerifier for Ver {}
}

mod psm {
    #[derive(Clone, Debug)]
    pub struct MintAttestor { pub pubkey: Vec<u8>, pub sig: Vec<u8> }
}

/// SIMULATED: a seat's signature over a statement
pub fn sign(pk: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"SIM-SIG");
    h.update(pk);
    h.update(msg);
    h.finalize().as_bytes().to_vec()
}

mod peg {
    use std::collections::{BTreeMap, BTreeSet};
    use crate::pqauth::PqVerifier;
    use crate::psm::MintAttestor;

    /// SIMULATED: the vault's three seats
    pub trait BondQuorum { fn seats(&self, vault: u32) -> Vec<Vec<u8>>; }
    pub struct Quorum;
    impl BondQuorum for Quorum {
        fn seats(&self, vault: u32) -> Vec<Vec<u8>> { (1u8..=3).map(|i| vec![vault as u8, i]).collect() }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PegOutcome { InsufficientThreshold, Replay, ConfidentialRedeemed }

    /// SIMULATED: a ledger id names its vault in its high bits
    pub fn ledger_vault(id: u32) -> u32 { id >> 8 }
    pub const COIN_ZEC_ASSET_ID: u32 = 0x33;
    /// SIMULATED: a vault key row (its start and, once replaced, when)
    #[derive(Clone, Debug)]
    pub struct VaultKeyRow { pub since_tick: u64, pub replaced_tick: Option<u64> }

//PEG_FNS

    #[derive(Default)]
    pub struct PegLedger {
        pub spent_burns: BTreeSet<[u8; 32]>,
        pub released: BTreeSet<[u8; 32]>,
        pub confidential_deposit_ids: BTreeSet<[u8; 32]>,
        pub applied_ids: Vec<([u8; 32], u8)>,
        /// SIMULATED: the vault's key record and each row's recorded Zcash key
        pub rows: Vec<VaultKeyRow>,
        pub coin_keys: BTreeMap<u64, [u8; 32]>,
    }

    impl PegLedger {
//PEG_METHODS

        pub fn vault_keys(&self, _vault: u32) -> &[VaultKeyRow] { &self.rows }
        pub fn vault_coin_key(&self, _vault: u32, since: u64, _coin: u32) -> Option<[u8; 32]> { self.coin_keys.get(&since).copied() }

        /// SIMULATED: two thirds of the vault's seats signed the statement
        pub fn burn_signed(vault: u32, quorum: &dyn BondQuorum, _v: &dyn PqVerifier, msg: &[u8], attestors: &[MintAttestor]) -> bool {
            let seats = quorum.seats(vault);
            let good: BTreeSet<&Vec<u8>> = attestors.iter().filter(|a| seats.contains(&a.pubkey) && a.sig == crate::sign(&a.pubkey, msg)).map(|a| &a.pubkey).collect();
            good.len() * 3 >= seats.len() * 2
        }

        /// SIMULATED: the bridge PegIn apply's last three lines (peg.rs `peg_in_confidential_for`), as every node runs them
        pub fn mint(&mut self, deposit_id: [u8; 32]) {
            self.confidential_deposit_ids.insert(deposit_id);
            self.applied_ids.push((deposit_id, 0));
            self.authorize_deposit_release(&deposit_id);
        }
    }
}

mod eth_vault {
    pub type Address = [u8; 20];
    /// SIMULATED: the empty code hash (no forwarder standing)
    pub fn keccak(b: &[u8]) -> [u8; 32] { assert!(b.is_empty()); [0u8; 32] }
    pub fn atoms_of_wei(wei: u128) -> Option<u64> { u64::try_from(wei).ok() }
    /// SIMULATED: a deposit's tag from its sealed nonce
    pub fn deposit_tag(nonce: &[u8]) -> [u8; 32] { *blake3::Hasher::new_derive_key("sim deposit tag").update(nonce).finalize().as_bytes() }
    pub fn parse_address(s: &str) -> Option<Address> {
        let h = s.trim().strip_prefix("0x")?;
        if h.len() != 40 { return None; }
        let mut a = [0u8; 20];
        for (i, b) in a.iter_mut().enumerate() { *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?; }
        Some(a)
    }
    /// SIMULATED: EIP-55's shape (a letter is upper case where a hash of the lower-case text says so)
    pub fn address_text(a: &Address) -> String {
        let lower: String = a.iter().map(|b| format!("{b:02x}")).collect();
        let h = blake3::hash(lower.as_bytes());
        let mut out = String::from("0x");
        for (i, c) in lower.chars().enumerate() {
            let nibble = (h.as_bytes()[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 15;
            out.push(if c.is_ascii_alphabetic() && nibble >= 8 { c.to_ascii_uppercase() } else { c });
        }
        out
    }
}

mod spend_frontier {
    pub type Digest4 = [u64; 4];
    pub fn digest_to_lane_bytes(d: &Digest4) -> Vec<u8> { d.iter().flat_map(|x| x.to_le_bytes()).collect() }
}

mod frost_lane {
    /// SIMULATED: this custodian's view seed of a key row
    pub fn view_seed(_vault: u32, since: u64, _coin: u32) -> Option<[u8; 32]> { Some(*blake3::hash(&since.to_le_bytes()).as_bytes()) }
}

mod sol {
    /// SIMULATED: Base58 stood in by hex (both one spelling for 32 bytes)
    pub fn address(k: &[u8; 32]) -> String { k.iter().map(|b| format!("{b:02x}")).collect::<String>() + "s" }
    pub fn parse_address(s: &str) -> Option<[u8; 32]> {
        let h = s.trim().strip_suffix('s')?;
        if h.len() != 64 { return None; }
        let mut a = [0u8; 32];
        for (i, b) in a.iter_mut().enumerate() { *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?; }
        Some(a)
    }
}

macro_rules! sim_watch {
    ($name:ident, $tag:literal) => {
        pub mod $name {
            pub fn retire_reserve_watch(address: &str) { crate::RETIRED.with(|r| r.borrow_mut().push(($tag, address.to_string()))); }
        }
    };
}
sim_watch!(btc_watch, "btc");
sim_watch!(xmr_watch, "xmr");
pub mod zec_watch {
    pub fn retire_reserve_watch(address: &str) { crate::RETIRED.with(|r| r.borrow_mut().push(("zec", address.to_string()))); }
    /// SIMULATED: the diversifier a Zcash address names (any `u1…` text here)
    pub fn key_of(address: &str) -> Option<String> { address.trim().strip_prefix("u1").map(str::to_string) }
    /// SIMULATED: zec-light's `vault_address` (a hash of the key, its view seed and the tag)
    pub fn vault_address(ak: &[u8; 32], seed: &[u8; 32], _since: u64, tag: &[u8; 32]) -> Option<String> {
        let mut h = blake3::Hasher::new();
        h.update(ak);
        h.update(seed);
        h.update(tag);
        Some(format!("u1{}", &h.finalize().to_hex()[..40]))
    }
}

mod eth_watch {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Mutex, MutexGuard, OnceLock};
//ETHW_CACHE
    fn cache() -> MutexGuard<'static, DepositCache> {
        static C: OnceLock<Mutex<DepositCache>> = OnceLock::new();
        C.get_or_init(|| Mutex::new(DepositCache::default())).lock().unwrap()
    }
//ETHW_FNS
    /// SIMULATED: one sweep of every watched address at these finalized and latest balances
    pub fn sweep_now(bal: &BTreeMap<String, u128>) {
        let want: Vec<String> = cache().want.iter().cloned().collect();
        for k in want {
            let w = bal.get(&k).copied().unwrap_or(0);
            let mut c = cache();
            let before = c.seen.get(&k).map_or(0, |s| s.0);
            if let Some(r) = reading(before, w, w) { c.seen.insert(k, r); }
        }
    }
}

mod sol_watch {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Mutex, MutexGuard, OnceLock};
//SOLW_CACHE
    fn cache() -> MutexGuard<'static, DepositCache> {
        static C: OnceLock<Mutex<DepositCache>> = OnceLock::new();
        C.get_or_init(|| Mutex::new(DepositCache::default())).lock().unwrap()
    }
//SOLW_FNS
    /// SIMULATED: one sweep of every watched account at these finalized and confirmed balances
    pub fn sweep_now(bal: &BTreeMap<String, u64>) {
        let want: Vec<String> = cache().want.iter().cloned().collect();
        for k in want {
            let l = bal.get(&k).copied().unwrap_or(0);
            let mut c = cache();
            let before = c.seen.get(&k).map_or(0, |s| s.0);
            c.seen.insert(k, reading(before, l, l));
        }
    }
}

mod bridge_assets {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AddressKind { NativeRest, Monero, Ethereum, Solana, Zcash }
    pub struct Coin { pub address_kind: AddressKind }
    /// SIMULATED: the coin table's prefix rule
    pub fn by_address(a: &str) -> Coin {
        let address_kind = if a.starts_with("0x") { AddressKind::Ethereum } else if a.ends_with('s') && a.len() == 65 { AddressKind::Solana }
            else if a.starts_with("u1") { AddressKind::Zcash } else if a.starts_with('4') { AddressKind::Monero } else { AddressKind::NativeRest };
        Coin { address_kind }
    }
    impl AddressKind {
//RETIRE
    }
}

mod node_files {
//SWEPT
}

mod node {
    use crate::peg::{PegLedger, Quorum};
    pub struct Node { pub peg: PegLedger, pub validators: Quorum, pub release_own_pending: Vec<(u32, [u8; 32], Vec<[u8; 32]>, Vec<[u8; 32]>)>, pub vault: u32, pub tick: u64,
        /// A-F375: the releases this custodian queued and the chain has not folded (`Node::release_kept`)
        pub release_kept: Vec<(u32, [u8; 32], Vec<[u8; 32]>, Vec<[u8; 32]>)>, pub release_kept_fold: Vec<((u32, [u8; 32]), u64)>, pub release_kept_unread: bool }
    /// SIMULATED: the delta a mint's apply reads its address from
    pub struct Delta { pub reserve_address: String }
    impl Node {
        pub fn new(vault: u32) -> Self { Node { peg: PegLedger::default(), validators: Quorum, release_own_pending: Vec::new(), vault, tick: 0, release_kept: Vec::new(), release_kept_fold: Vec::new(), release_kept_unread: false } }
        /// SIMULATED: the chain's tick and unbonding window (a key's address window is a twenty-first of it: 10 ticks)
        pub fn chain_tick(&self) -> u64 { self.tick }
        pub fn unbond_ticks(&self) -> u64 { 210 }
        pub fn vault_here(&self) -> u32 { self.vault }
//MINTABLE
        pub fn peg(&self) -> &PegLedger { &self.peg }
        /// SIMULATED: this vault's ledger of a coin
        pub fn ledger_here(&self, coin: u32) -> u32 { (self.vault << 8) | (coin & 0xff) }
//RELEASE_BOOK_MAX
//NODE_METHODS
        /// the mint apply's watch retirement, as `advance_custodian_opening_from_delta` runs it for the published delta
        pub fn retire_at_mint(&mut self, from_published: Option<Delta>) {
//MINT_RETIRE
        }
    }
}

mod eth_payout {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use crate::eth_vault::{self, Address};
    use crate::node::Node;
    #[derive(Default)]
    pub struct EthBook { pub deposits: BTreeMap<[u8; 32], (Address, Address)> }
    /// SIMULATED: this node's ether source at the finalized block
    #[derive(Default)]
    pub struct EthRpc { pub bal: BTreeMap<Address, u128>, pub code: BTreeMap<Address, [u8; 32]> }
    impl EthRpc {
        pub fn balance_finalized(&self, a: &Address) -> Result<u128, ()> { Ok(self.bal.get(a).copied().unwrap_or(0)) }
        pub fn code_hash_finalized(&self, a: &Address) -> Result<[u8; 32], ()> { Ok(self.code.get(a).copied().unwrap_or([0u8; 32])) }
    }
    pub struct EthPayoutLane { pub book: EthBook, pub book_path: PathBuf, pub swept: crate::node_files::SweptDeposits, pub saves: u32 }
    impl EthPayoutLane {
        /// the lane's own constructor's sibling-file line, with the book SIMULATED as kept in RAM by the test
        pub fn open(book: EthBook) -> Self {
            let book_path = PathBuf::from("eth.book");
            let swept = crate::node_files::SweptDeposits::open(&book_path);
            EthPayoutLane { book, book_path, swept, saves: 0 }
        }
        fn save(&mut self) { self.saves += 1; }
//ETH_FNS
    }
}

mod sol_payout {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use crate::node::Node;
    #[derive(Default)]
    pub struct SolBook { pub deposits: BTreeMap<[u8; 32], (u64, [u8; 32])> }
    /// SIMULATED: a judged move (a sweep when it names a deposit's tag)
    pub struct SolCost { pub tag: Option<[u8; 32]>, pub ok: bool, pub k: [u8; 32] }
    impl SolCost {
        pub fn key(&self) -> [u8; 32] { self.k }
        pub fn encode(&self) -> Vec<u8> { self.k.to_vec() }
    }
    #[derive(Default)]
    pub struct SolCosts { pub evidence: BTreeMap<[u8; 32], Vec<u8>> }
    pub fn book_path() -> PathBuf { PathBuf::from("sol.book") }
    pub struct SolPayoutLane { pub book: SolBook, pub swept: crate::node_files::SweptDeposits, pub costs: SolCosts, pub saves: u32 }
    impl SolPayoutLane {
        /// the lane's own constructor's sibling-file line, with the book SIMULATED as kept in RAM by the test
        pub fn open(book: SolBook) -> Self {
            SolPayoutLane { book, swept: crate::node_files::SweptDeposits::open(&book_path()), costs: SolCosts::default(), saves: 0 }
        }
        fn save(&mut self) { self.saves += 1; }
//SOL_FNS
    }
}

mod zec_payout {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;
    use crate::node::Node;
    pub struct LiveKey { pub ak: [u8; 32], pub seed: [u8; 32], pub since_tick: u64 }
    thread_local! {
        /// SIMULATED: each key's view (zec-light `vault_received`): its notes, or `None` when the view does not answer
        pub static VIEWS: std::cell::RefCell<BTreeMap<[u8; 32], Option<Vec<serde_json::Value>>>> = Default::default();
    }
    /// as zec-light: a note names its address only when the call asks `addresses: true`
    pub fn view_of(key: &LiveKey, method: &str, params: serde_json::Value) -> Option<serde_json::Value> {
        assert_eq!(method, "vault_received");
        let named = params["addresses"].as_bool() == Some(true);
        let notes = VIEWS.with(|v| v.borrow().get(&key.ak).cloned().flatten())?;
        let notes: Vec<serde_json::Value> = notes.into_iter().map(|mut n| { if !named { n["address"] = serde_json::Value::Null; } n }).collect();
        Some(serde_json::json!({ "notes": notes }))
    }
    fn book_path() -> PathBuf { PathBuf::from("zec.book") }
//ZEC_FREE
    pub struct ZecPayoutLane { pub swept: crate::node_files::SweptDeposits }
    impl ZecPayoutLane {
        /// the lane's own constructor's sibling-file line (the rest of the lane SIMULATED away)
        pub fn open() -> Self { ZecPayoutLane { swept: crate::node_files::SweptDeposits::open(&book_path()) } }
//ZEC_FNS
    }
}

use node::Node;
use peg::PegOutcome;

#[derive(Default)]
struct T { failed: usize, passed: usize }
impl T {
    fn check(&mut self, name: &str, ok: bool, what: String) {
        if ok { self.passed += 1; println!("PASS {name}: {what}"); } else { self.failed += 1; println!("FAIL {name}: {what}"); }
    }
}

/// SIMULATED: the statement the vault signs (the release's own fields, in order)
fn statement(ledger: u32, txid: &[u8; 32], burns: &[[u8; 32]], swept: &[[u8; 32]]) -> Vec<u8> {
    let mut m = ledger.to_le_bytes().to_vec();
    m.extend_from_slice(txid);
    for b in burns.iter().chain(swept) { m.extend_from_slice(b); }
    m.push(burns.len() as u8);
    m
}

/// SIMULATED: two of the vault's three seats sign every queued release, and the block carries it to the fold
fn frame_all(node: &mut Node) -> Vec<PegOutcome> {
    let queued = std::mem::take(&mut node.release_own_pending);
    queued.iter().map(|(ledger, txid, burns, swept)| {
        let msg = statement(*ledger, txid, burns, swept);
        let atts: Vec<psm::MintAttestor> = (1u8..=2).map(|i| { let pk = vec![node.vault as u8, i]; psm::MintAttestor { sig: sign(&pk, &msg), pubkey: pk } }).collect();
        node.apply_release_confirm(*ledger, burns, swept, &msg, &pqauth::Ver, &atts)
    }).collect()
}

fn bytes_at(path: &str) -> Option<Vec<u8>> {
    DISK.with(|d| d.borrow().get(Path::new(path)).cloned())
}

fn ids_at(path: &str) -> Option<BTreeSet<[u8; 32]>> {
    bytes_at(path).and_then(|b| postcard::from_bytes(&b).ok())
}

fn eth_id(a: &[u8; 20]) -> [u8; 32] {
    peg::deposit_id_for_reserve_address(&eth_vault::address_text(a))
}

fn on_disk(path: &str) -> usize {
    DISK.with(|d| d.borrow().get(Path::new(path)).map(|b| b.len())).unwrap_or(0)
}

const ETH: u32 = 0x31;
const SOL: u32 = 0x32;

fn main() {
    let mut t = T::default();
    let at = [0xa1u8; 20];
    let text = eth_vault::address_text(&at);
    let d = peg::deposit_id_for_reserve_address(&text);
    let key = peg::deposit_release_key(&d);
    t.check("K1", key != d && peg::deposit_release_key(&[1; 32]) != peg::deposit_release_key(&[2; 32]) && peg::deposit_id_for_reserve_address(&text.to_lowercase()) != d,
        format!("key {} id {}, one key per deposit, the id of the EIP-55 text only", key != d, d != peg::deposit_id_for_reserve_address(&text.to_lowercase())));

    // E1: the whole cycle
    let mut node = Node::new(1);
    node.peg.mint(d);
    let ledger = node.ledger_here(ETH);
    let mut book = eth_payout::EthBook::default();
    book.deposits.insert([7; 32], ([0xee; 20], at));
    let mut lane = eth_payout::EthPayoutLane::open(book);
    let mut rpc = eth_payout::EthRpc::default();
    rpc.code.insert(at, [9; 32]);
    lane.prune_swept(&rpc);
    let kept = on_disk("eth.swept") > 0;
    let dropped = lane.book.deposits.is_empty();
    lane.release_swept(&mut node, ETH);
    let queued = node.release_own_pending.clone();
    let want = vec![(ledger, key, vec![key], vec![d])];
    let applied = frame_all(&mut node);
    let gone = !node.peg.deposit_minted(&d) && !node.peg.release_pending(&key);
    lane.release_swept(&mut node, ETH);
    let after = node.release_own_pending.clone();
    t.check("E1", kept && dropped && queued == want && applied == vec![PegOutcome::ConfidentialRedeemed] && gone && after.is_empty() && on_disk("eth.swept") <= 1,
        format!("kept beside the book {kept}, row dropped {dropped}, queued the release {}, applied {applied:?}, both entries gone {gone}, nothing queued after {}", queued == want, after.is_empty()));

    // E2: not swept yet
    let mut node = Node::new(1);
    let at2 = [0xa2u8; 20];
    let d2 = peg::deposit_id_for_reserve_address(&eth_vault::address_text(&at2));
    node.peg.mint(d2);
    DISK.with(|x| x.borrow_mut().clear());
    let mut book = eth_payout::EthBook::default();
    book.deposits.insert([2; 32], ([0xee; 20], at2));
    let mut lane = eth_payout::EthPayoutLane::open(book);
    let mut rpc = eth_payout::EthRpc::default();
    rpc.bal.insert(at2, 5);
    rpc.code.insert(at2, [9; 32]);
    lane.prune_swept(&rpc);
    let valued = lane.book.deposits.len() == 1;
    rpc.bal.insert(at2, 0);
    rpc.code.remove(&at2);
    lane.prune_swept(&rpc);
    let bare = lane.book.deposits.len() == 1;
    lane.release_swept(&mut node, ETH);
    t.check("E2", valued && bare && node.release_own_pending.is_empty() && node.peg.deposit_minted(&d2),
        format!("value still there keeps the row {valued}, no forwarder keeps the row {bare}, nothing queued {}", node.release_own_pending.is_empty()));

    // E3: the id cannot be written
    rpc.code.insert(at2, [9; 32]);
    FAIL_WRITES.with(|f| *f.borrow_mut() = true);
    lane.prune_swept(&rpc);
    let held = lane.book.deposits.len() == 1;
    FAIL_WRITES.with(|f| *f.borrow_mut() = false);
    lane.prune_swept(&rpc);
    let then = lane.book.deposits.is_empty() && on_disk("eth.swept") > 0;
    t.check("E3", held && then, format!("a refused write keeps the row {held}, the next poll keeps the id and drops the row {then}"));

    // E4: restart between the sweep and the release
    drop(lane);
    let mut lane = eth_payout::EthPayoutLane::open(eth_payout::EthBook::default());
    lane.release_swept(&mut node, ETH);
    let requeued = node.release_own_pending.clone() == vec![(node.ledger_here(ETH), peg::deposit_release_key(&d2), vec![peg::deposit_release_key(&d2)], vec![d2])];
    let applied = frame_all(&mut node);
    lane.release_swept(&mut node, ETH);
    t.check("E4", requeued && applied == vec![PegOutcome::ConfidentialRedeemed] && !node.peg.deposit_minted(&d2) && node.release_own_pending.is_empty(),
        format!("re-opened and queued {requeued}, applied {applied:?}, id gone {}", !node.peg.deposit_minted(&d2)));

    // E5: a release lost before it was framed is queued again
    let mut node = Node::new(1);
    let at5 = [0xa5u8; 20];
    let d5 = peg::deposit_id_for_reserve_address(&eth_vault::address_text(&at5));
    node.peg.mint(d5);
    let mut book = eth_payout::EthBook::default();
    book.deposits.insert([5; 32], ([0xee; 20], at5));
    let mut lane = eth_payout::EthPayoutLane::open(book);
    let mut rpc = eth_payout::EthRpc::default();
    rpc.code.insert(at5, [9; 32]);
    lane.prune_swept(&rpc);
    lane.release_swept(&mut node, ETH);
    let first = node.release_own_pending.len() == 1;
    node.release_own_pending.clear(); // SIMULATED: the queue is lost before the release is framed (a restart, or a signature never gathered)
    lane.release_swept(&mut node, ETH);
    let again = node.release_own_pending.iter().any(|(_, _, _, s)| s == &vec![d5]);
    let a5 = frame_all(&mut node);
    t.check("E5", first && again && a5 == vec![PegOutcome::ConfidentialRedeemed] && !node.peg.deposit_minted(&d5),
        format!("queued {first}, lost, queued again next poll {again}, applied {a5:?}"));

    // S1: SOL, a sweep that landed final
    let acct = [0x5au8; 32];
    let ds = peg::deposit_id_for_reserve_address(&sol::address(&acct));
    let mut node = Node::new(2);
    node.peg.mint(ds);
    let mut book = sol_payout::SolBook::default();
    book.deposits.insert([3; 32], (40, acct));
    book.deposits.insert([4; 32], (40, [0x5b; 32]));
    let mut lane = sol_payout::SolPayoutLane::open(book);
    lane.keep_cost(&sol_payout::SolCost { tag: Some([3; 32]), ok: true, k: [1; 32] });
    let s_kept = on_disk("sol.swept") > 0 && !lane.book.deposits.contains_key(&[3; 32]) && lane.costs.evidence.contains_key(&[1; 32]);
    lane.release_swept(&mut node, SOL);
    let s_queued = node.release_own_pending.clone() == vec![(node.ledger_here(SOL), peg::deposit_release_key(&ds), vec![peg::deposit_release_key(&ds)], vec![ds])];
    let s_applied = frame_all(&mut node);
    lane.release_swept(&mut node, SOL);
    t.check("S1", s_kept && s_queued && s_applied == vec![PegOutcome::ConfidentialRedeemed] && !node.peg.deposit_minted(&ds) && node.release_own_pending.is_empty(),
        format!("kept, dropped, evidence kept {s_kept}; queued {s_queued}; applied {s_applied:?}; id gone {}", !node.peg.deposit_minted(&ds)));

    // S2: a failed sweep, an unknown tag
    lane.keep_cost(&sol_payout::SolCost { tag: Some([4; 32]), ok: false, k: [2; 32] });
    lane.keep_cost(&sol_payout::SolCost { tag: Some([9; 32]), ok: true, k: [3; 32] });
    lane.release_swept(&mut node, SOL);
    t.check("S2", lane.book.deposits.contains_key(&[4; 32]) && node.release_own_pending.is_empty(),
        format!("the failed sweep's deposit stays booked {}, nothing queued {}", lane.book.deposits.contains_key(&[4; 32]), node.release_own_pending.is_empty()));

    // S3: restart between the sweep and the release
    let acct3 = [0x5cu8; 32];
    let d3 = peg::deposit_id_for_reserve_address(&sol::address(&acct3));
    node.peg.mint(d3);
    lane.book.deposits.insert([5; 32], (40, acct3));
    lane.keep_cost(&sol_payout::SolCost { tag: Some([5; 32]), ok: true, k: [4; 32] });
    drop(lane);
    let mut lane = sol_payout::SolPayoutLane::open(sol_payout::SolBook::default());
    lane.release_swept(&mut node, SOL);
    let r3 = node.release_own_pending.iter().any(|(_, _, _, s)| s == &vec![d3]);
    let a3 = frame_all(&mut node);
    t.check("S3", r3 && a3.contains(&PegOutcome::ConfidentialRedeemed) && !node.peg.deposit_minted(&d3), format!("re-opened and queued {r3}, applied {a3:?}"));

    // W1: ether, the attestor's reading after the release
    let mut node = Node::new(1);
    let aw = [0xb1u8; 20];
    let tw = eth_vault::address_text(&aw);
    let dw = peg::deposit_id_for_reserve_address(&tw);
    let other = eth_vault::address_text(&[0xb2u8; 20]);
    eth_watch::watch_issued_reserve(&tw);
    eth_watch::watch_issued_reserve(&other);
    let mut bal = BTreeMap::new();
    bal.insert(eth_watch::key_of(&tw).unwrap(), 1000u128);
    bal.insert(eth_watch::key_of(&other).unwrap(), 70u128);
    eth_watch::sweep_now(&bal);
    node.peg.mint(dw);
    bal.insert(eth_watch::key_of(&tw).unwrap(), 0); // the vault swept it
    eth_watch::sweep_now(&bal);
    let held_high = eth_watch::confirmed_pending_cached(&tw) == Some((1000, 0));
    node.queue_deposit_swept(node.ledger_here(ETH), &dw);
    frame_all(&mut node);
    let forgot = eth_watch::confirmed_pending_cached(&tw).is_none();
    eth_watch::watch_issued_reserve(&tw); // a second request at the address
    eth_watch::sweep_now(&bal);
    let fresh = eth_watch::confirmed_pending_cached(&tw);
    t.check("W1", held_high && forgot && fresh == Some((0, 0)) && !node.peg.deposit_minted(&dw) && eth_watch::confirmed_pending_cached(&other) == Some((70, 0)),
        format!("before: the reading stays at the swept 1000 {held_high}; after the release: forgotten {forgot}, a second request reads {fresh:?} (a mint needs 1000), the other deposit keeps 70"));

    // W2: SOL, the same, then new money
    let mut node = Node::new(2);
    let aw = sol::address(&[0x6au8; 32]);
    let dw = peg::deposit_id_for_reserve_address(&aw);
    sol_watch::watch_issued_reserve(&aw);
    let mut bal = BTreeMap::new();
    bal.insert(sol_watch::key_of(&aw).unwrap(), 500u64);
    sol_watch::sweep_now(&bal);
    node.peg.mint(dw);
    bal.insert(sol_watch::key_of(&aw).unwrap(), 0);
    sol_watch::sweep_now(&bal);
    let high = sol_watch::confirmed_pending_cached(&aw) == Some((500, 0));
    node.queue_deposit_swept(node.ledger_here(SOL), &dw);
    frame_all(&mut node);
    sol_watch::watch_issued_reserve(&aw);
    bal.insert(sol_watch::key_of(&aw).unwrap(), 300);
    sol_watch::sweep_now(&bal);
    let fresh = sol_watch::confirmed_pending_cached(&aw);
    t.check("W2", high && fresh == Some((300, 0)), format!("before: 500 held {high}; after the release a new 300 reads {fresh:?} (never 500)"));

    // Q1: the queue's room
    let mut node = Node::new(1);
    let dq = [0x71u8; 32];
    node.peg.mint(dq);
    let payout = (node.ledger_here(ETH), [0xffu8; 32], vec![[0xfeu8; 32]], Vec::new());
    node.release_own_pending.push(payout.clone());
    for i in 0..(Node::RELEASE_BOOK_MAX / 2 - 1) { node.release_own_pending.push((1, [i as u8; 32], vec![[i as u8; 32]], Vec::new())); }
    let full_owed = node.queue_deposit_swept(node.ledger_here(ETH), &dq);
    let full_n = node.release_own_pending.len();
    node.release_own_pending.pop();
    let room = node.queue_deposit_swept(node.ledger_here(ETH), &dq);
    let room_n = node.release_own_pending.len();
    t.check("Q1", full_owed && full_n == Node::RELEASE_BOOK_MAX / 2 && room && room_n == Node::RELEASE_BOOK_MAX / 2 && node.release_own_pending[0] == payout,
        format!("half full: owed {full_owed}, queue stays {full_n}; with room: queued ({room_n}); the payout release first and kept"));

    // Q2: what the release names
    let mut node = Node::new(1);
    let (a, b, c, e) = ([0x81u8; 32], [0x82u8; 32], [0x83u8; 32], [0x84u8; 32]);
    for x in [a, b, c] { node.peg.mint(x); }
    node.peg.confidential_deposit_ids.remove(&b);
    node.peg.released.insert(peg::deposit_release_key(&c));
    let ka = peg::deposit_release_key(&a);
    let kb = peg::deposit_release_key(&b);
    let kc = peg::deposit_release_key(&c);
    let ok = node.deposit_swept_release(&a) == Some((ka, vec![ka], vec![a])) && node.deposit_swept_release(&b) == Some((kb, vec![kb], vec![]))
        && node.deposit_swept_release(&c) == Some((kc, vec![], vec![c])) && node.deposit_swept_release(&e).is_none() && !node.queue_deposit_swept(1, &e);
    t.check("Q2", ok, format!("key and id / key alone / id alone / nothing (and nothing queued): {ok}"));

    // R1: the door's refusals, nothing moves
    let mut node = Node::new(1);
    let dm = [0x91u8; 32];
    node.peg.mint(dm);
    let l = node.ledger_here(ETH);
    let never = [0x92u8; 32];
    let msg = statement(l, &never, &[], &[never]);
    let atts: Vec<psm::MintAttestor> = (1u8..=2).map(|i| { let pk = vec![1u8, i]; psm::MintAttestor { sig: sign(&pk, &msg), pubkey: pk } }).collect();
    let r_never = node.apply_release_confirm(l, &[], &[never], &msg, &pqauth::Ver, &atts);
    let km = peg::deposit_release_key(&dm);
    let msg = statement(l, &km, &[km], &[dm]);
    let one: Vec<psm::MintAttestor> = vec![{ let pk = vec![1u8, 1]; psm::MintAttestor { sig: sign(&pk, &msg), pubkey: pk } }];
    let r_one = node.apply_release_confirm(l, &[km], &[dm], &msg, &pqauth::Ver, &one);
    t.check("R1", r_never == PegOutcome::Replay && r_one == PegOutcome::InsufficientThreshold && node.peg.deposit_minted(&dm) && node.peg.release_pending(&km),
        format!("never minted {r_never:?}, one of three {r_one:?}, both entries still there"));

    // Z1: the mint's apply retires each coin's watch in its own watcher
    let mut node = Node::new(1);
    let ez = eth_vault::address_text(&[0xc1u8; 20]);
    let sz = sol::address(&[0x7au8; 32]);
    eth_watch::watch_issued_reserve(&ez);
    sol_watch::watch_issued_reserve(&sz);
    let mut eb = BTreeMap::new();
    eb.insert(eth_watch::key_of(&ez).unwrap(), 9u128);
    eth_watch::sweep_now(&eb);
    let mut sb = BTreeMap::new();
    sb.insert(sol_watch::key_of(&sz).unwrap(), 9u64);
    sol_watch::sweep_now(&sb);
    RETIRED.with(|r| r.borrow_mut().clear());
    for a in ["bc1qdeposit", "4AdeposiT", "u1deposit", ez.as_str(), sz.as_str()] {
        node.retire_at_mint(Some(node::Delta { reserve_address: a.to_string() }));
    }
    let log = RETIRED.with(|r| r.borrow().clone());
    let zec = log.contains(&("zec", "u1deposit".to_string()));
    let btc = log.contains(&("btc", "bc1qdeposit".to_string()));
    let xmr = log.contains(&("xmr", "4AdeposiT".to_string()));
    let eth_gone = eth_watch::confirmed_pending_cached(&ez).is_none();
    let sol_gone = sol_watch::confirmed_pending_cached(&sz).is_none();
    t.check("Z1", zec && btc && xmr && eth_gone && sol_gone, format!("zec {zec}, btc {btc}, xmr {xmr}, eth {eth_gone}, sol {sol_gone}"));

    // F1: a file that does not read is never written over; once it reads, the owed release is asked and the new sweep kept
    DISK.with(|x| x.borrow_mut().clear());
    let mut node = Node::new(1);
    let (fa, fb) = ([0xd1u8; 20], [0xd2u8; 20]);
    let (da, db) = (eth_id(&fa), eth_id(&fb));
    node.peg.mint(da);
    node.peg.mint(db);
    let mut rpc = eth_payout::EthRpc::default();
    rpc.code.insert(fa, [9; 32]);
    rpc.code.insert(fb, [9; 32]);
    let mut book = eth_payout::EthBook::default();
    book.deposits.insert([1; 32], ([0xee; 20], fa));
    let mut lane = eth_payout::EthPayoutLane::open(book);
    lane.prune_swept(&rpc);
    drop(lane); // a restart, with da's release still owed and the vault's only custodian the one who saw it
    let first = bytes_at("eth.swept");
    FAIL_READS.with(|f| *f.borrow_mut() = true);
    let mut book = eth_payout::EthBook::default();
    book.deposits.insert([2; 32], ([0xee; 20], fb));
    let mut lane = eth_payout::EthPayoutLane::open(book);
    lane.prune_swept(&rpc);
    lane.release_swept(&mut node, ETH);
    let held = lane.book.deposits.len() == 1 && bytes_at("eth.swept") == first && node.release_own_pending.is_empty();
    FAIL_READS.with(|f| *f.borrow_mut() = false);
    lane.prune_swept(&rpc);
    lane.release_swept(&mut node, ETH);
    let named: BTreeSet<[u8; 32]> = node.release_own_pending.iter().flat_map(|(_, _, _, s)| s.clone()).collect();
    let applied = frame_all(&mut node);
    let gone = !node.peg.deposit_minted(&da) && !node.peg.deposit_minted(&db);
    t.check("F1", first.is_some() && held && named == BTreeSet::from([da, db]) && applied == vec![PegOutcome::ConfidentialRedeemed; 2] && gone,
        format!("unread: the new sweep's row kept and the file untouched {held}; read again: both named {}, applied {applied:?}, both gone {gone}", named == BTreeSet::from([da, db])));

    // F2: damaged bytes (a cut file) keep every whole id, and are kept aside before the file is written again
    DISK.with(|x| x.borrow_mut().clear());
    let mut node = Node::new(1);
    let (dc, dd, de) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
    for d in [dc, dd, de] { node.peg.mint(d); }
    let whole = postcard::to_allocvec(&BTreeSet::from([dc, dd, de])).unwrap();
    let cut = whole[..whole.len() - 10].to_vec();
    DISK.with(|x| x.borrow_mut().insert(PathBuf::from("eth.swept"), cut.clone()));
    let mut lane = eth_payout::EthPayoutLane::open(eth_payout::EthBook::default());
    let aside = bytes_at("eth.swept-damaged") == Some(cut.clone());
    lane.release_swept(&mut node, ETH);
    let named: BTreeSet<[u8; 32]> = node.release_own_pending.iter().flat_map(|(_, _, _, s)| s.clone()).collect();
    let applied = frame_all(&mut node);
    lane.release_swept(&mut node, ETH);
    t.check("F2", aside && named == BTreeSet::from([dc, dd]) && applied.len() == 2 && ids_at("eth.swept") == Some(BTreeSet::new()),
        format!("bytes kept aside {aside}; the two whole ids named {} (the cut one is lost with its bytes), applied {applied:?}; the file rewritten whole {}",
            named == BTreeSet::from([dc, dd]), ids_at("eth.swept") == Some(BTreeSet::new())));

    // F3: damaged bytes whose aside copy is refused stay unread: their owed id is still asked, nothing is written over them
    DISK.with(|x| x.borrow_mut().clear());
    let mut node = Node::new(1);
    let (dg, dh) = ([0x44u8; 32], [0x55u8; 32]);
    node.peg.mint(dg);
    let mut damaged = postcard::to_allocvec(&BTreeSet::from([dg, dh])).unwrap();
    damaged.push(0xff);
    DISK.with(|x| x.borrow_mut().insert(PathBuf::from("eth.swept"), damaged.clone()));
    REFUSE_SUFFIX.with(|s| *s.borrow_mut() = "swept-damaged");
    let mut lane = eth_payout::EthPayoutLane::open(eth_payout::EthBook::default());
    lane.release_swept(&mut node, ETH);
    let asked = node.release_own_pending.iter().any(|(_, _, _, s)| s == &vec![dg]);
    let untouched = bytes_at("eth.swept") == Some(damaged.clone()) && bytes_at("eth.swept-damaged").is_none();
    REFUSE_SUFFIX.with(|s| *s.borrow_mut() = "");
    frame_all(&mut node);
    lane.release_swept(&mut node, ETH);
    let healed = bytes_at("eth.swept-damaged") == Some(damaged.clone()) && ids_at("eth.swept") == Some(BTreeSet::new()) && !node.peg.deposit_minted(&dg);
    t.check("F3", asked && untouched && healed, format!("aside refused: the owed id asked {asked}, the damaged file untouched {untouched}; aside kept, then rewritten and released {healed}"));

    // Z2..Z6: Zcash. Key row 10 replaced at tick 100 by row 100: its addresses mint until tick 110 (a window of 10 ticks)
    const ZEC: u32 = peg::COIN_ZEC_ASSET_ID;
    let (k1, k2) = ([0xe1u8; 32], [0xe2u8; 32]);
    let (seed1, seed2) = (frost_lane::view_seed(1, 10, ZEC).unwrap(), frost_lane::view_seed(1, 100, ZEC).unwrap());
    let zec_node = || {
        let mut n = Node::new(1);
        n.peg.rows = vec![peg::VaultKeyRow { since_tick: 10, replaced_tick: Some(100) }, peg::VaultKeyRow { since_tick: 100, replaced_tick: None }];
        n.peg.coin_keys.insert(10, k1);
        n.peg.coin_keys.insert(100, k2);
        n
    };
    let views = || vec![zec_payout::LiveKey { ak: k2, seed: seed2, since_tick: 100 }, zec_payout::LiveKey { ak: k1, seed: seed1, since_tick: 10 }];
    let blind = |x: u64| -> spend_frontier::Digest4 { [x, x, x, x] };
    let zaddr = |b: u64| zec_watch::vault_address(&k1, &seed1, 10, &eth_vault::deposit_tag(&spend_frontier::digest_to_lane_bytes(&blind(b)))).unwrap();
    let note = |a: &str, zat: u64| serde_json::json!({ "address": a, "zat": zat });
    let set_view = |ak: [u8; 32], notes: Option<Vec<serde_json::Value>>| zec_payout::VIEWS.with(|v| { v.borrow_mut().insert(ak, notes); });

    DISK.with(|x| x.borrow_mut().clear());
    let mut node = zec_node();
    let addr_a = zaddr(7);
    let da = peg::deposit_id_for_reserve_address(&addr_a);
    node.peg.mint(da);
    let handover = zec_watch::vault_address(&k1, &seed1, 10, &[0x99; 32]).unwrap();
    let late = zaddr(8);
    set_view(k1, Some(vec![note(&addr_a, 50), note(&addr_a, 20), note(&handover, 900), note(&late, 5)]));
    set_view(k2, Some(Vec::new()));
    let mut lane = zec_payout::ZecPayoutLane::open();
    node.tick = 105;
    let held = lane.keep_closed(&mut node, ZEC, &views());
    let door_open = node.zec_reserve_address_is_vaults_own(1, &addr_a, &blind(7));
    t.check("Z2", held.is_empty() && node.release_own_pending.is_empty() && on_disk("zec.swept") == 0 && door_open && node.peg.deposit_minted(&da),
        format!("inside the replaced key's window its minted deposit is neither kept nor released ({}), the door still takes its address {door_open}", node.release_own_pending.is_empty()));

    node.tick = 110;
    let held = lane.keep_closed(&mut node, ZEC, &views());
    let ka = peg::deposit_release_key(&da);
    let named = node.release_own_pending.clone() == vec![(node.ledger_here(ZEC), ka, vec![ka], vec![da])];
    let applied = frame_all(&mut node);
    let gone = !node.peg.deposit_minted(&da) && !node.peg.release_pending(&ka);
    let door_shut = !node.zec_reserve_address_is_vaults_own(1, &addr_a, &blind(7));
    let again = lane.keep_closed(&mut node, ZEC, &views()).is_empty() && node.release_own_pending.is_empty();
    t.check("Z3", held.is_empty() && named && applied == vec![PegOutcome::ConfidentialRedeemed] && gone && door_shut && again,
        format!("window closed: the one minted deposit (two notes; a hand-over's and a late deposit's name nothing) released {named}, applied {applied:?}, both entries gone {gone}; the door refuses its address {door_shut}, so no second mint; nothing more asked {again}"));

    DISK.with(|x| x.borrow_mut().clear());
    let mut node = zec_node();
    node.tick = 110;
    let addr_b = zaddr(9);
    let db = peg::deposit_id_for_reserve_address(&addr_b);
    node.peg.mint(db);
    set_view(k1, Some(vec![note(&addr_b, 40)]));
    let mut lane = zec_payout::ZecPayoutLane::open();
    FAIL_WRITES.with(|f| *f.borrow_mut() = true);
    let held_w = lane.keep_closed(&mut node, ZEC, &views());
    let quiet = node.release_own_pending.is_empty();
    FAIL_WRITES.with(|f| *f.borrow_mut() = false);
    let freed = lane.keep_closed(&mut node, ZEC, &views());
    let asked = node.release_own_pending.iter().any(|(_, _, _, s)| s == &vec![db]);
    t.check("Z4", held_w == BTreeSet::from([10]) && quiet && freed.is_empty() && asked,
        format!("a deposit not kept (the write refused) holds the key's retire {:?} and asks nothing {quiet}; kept, the retire is free {} and the release asked {asked}", held_w, freed.is_empty()));

    set_view(k1, None);
    set_view(k2, None);
    let held_v = lane.keep_closed(&mut node, ZEC, &views());
    // (Codex REVIEW 13ee93c594f0b8f8) an older zec-light lists a minted deposit's note without its address: coverage unknown
    let addr_c = zaddr(11);
    let dc = peg::deposit_id_for_reserve_address(&addr_c);
    node.peg.mint(dc);
    node.release_own_pending.clear();
    set_view(k1, Some(vec![serde_json::json!({ "zat": 40 }), serde_json::json!({ "zat": 30 })]));
    let held_old = lane.keep_closed(&mut node, ZEC, &views());
    // a list naming one note and leaving the other out is no more complete
    set_view(k1, Some(vec![note(&addr_b, 40), serde_json::json!({ "zat": 30 })]));
    let held_mixed = lane.keep_closed(&mut node, ZEC, &views());
    let unasked = !node.release_own_pending.iter().any(|(_, _, _, s)| s == &vec![dc]);
    // the view names them all (its zec-light updated): the omitted deposit is kept, its release asked, the retire free
    set_view(k1, Some(vec![note(&addr_b, 40), note(&addr_c, 30)]));
    let held_whole = lane.keep_closed(&mut node, ZEC, &views());
    let asked_c = node.release_own_pending.iter().any(|(_, _, _, s)| s == &vec![dc]);
    t.check("Z5", held_v == BTreeSet::from([10]) && held_old == BTreeSet::from([10]) && held_mixed == BTreeSet::from([10]) && unasked && held_whole.is_empty() && asked_c,
        format!("a closed key's view that does not answer holds its retire {held_v:?} (the current key's is never asked); a list without addresses (an older zec-light) holds it {held_old:?}, a list leaving one out holds it {held_mixed:?}, its deposit unasked {unasked}; the next whole view keeps the omitted deposit and asks its release {asked_c}, the retire free {held_whole:?}"));

    node.release_own_pending.clear(); // SIMULATED: the queue lost
    node.peg.rows.retain(|r| r.since_tick != 10); // the closed key retired: its view is no longer followed
    let live = vec![zec_payout::LiveKey { ak: k2, seed: seed2, since_tick: 100 }];
    lane.keep_closed(&mut node, ZEC, &live);
    let still = node.release_own_pending.iter().any(|(_, _, _, s)| s == &vec![db]);
    let applied = frame_all(&mut node);
    t.check("Z6", still && applied.contains(&PegOutcome::ConfidentialRedeemed) && !node.peg.deposit_minted(&db),
        format!("after the key retired, the kept deposit is still named {still} and applied {applied:?}"));

//SR
    println!("{} failed", t.failed);
    std::process::exit(if t.failed == 0 { 0 } else { 1 });
}
'''

OLD_SWEPT = '''/// this revision keeps no swept deposit (it has no such file)
#[derive(Debug, Default)]
pub struct SweptDeposits;
impl SweptDeposits {
    pub fn open(_book: &std::path::Path) -> Self { SweptDeposits }
    pub fn note(&mut self, _book: &std::path::Path, _d: [u8; 32]) -> bool { true }
    pub fn retain_owed(&mut self, _book: &std::path::Path, _owed: impl FnMut(&[u8; 32]) -> bool) {}
}
'''
OLD_NODE = '''        /// this revision has no swept deposit release
        pub fn deposit_swept_release(&self, _d: &[u8; 32]) -> Option<([u8; 32], Vec<[u8; 32]>, Vec<[u8; 32]>)> { None }
        pub fn queue_deposit_swept(&mut self, _l: u32, _d: &[u8; 32]) -> bool { false }
'''
OLD_RETIRE_ID = '''    /// this revision retires no watch by deposit id
    pub fn retire_deposit_id(_d: &[u8; 32]) {}
'''
OLD_LANE_RELEASE = '''    /// this revision names no swept deposit in a release
    fn release_swept(&mut self, _node: &mut Node, _c: u32) {}
'''


OLD_KEEP_CLOSED = '''    /// this revision keeps no Zcash deposit and holds no retire for one
    pub fn keep_closed(&mut self, _node: &mut Node, _coin: u32, _views: &[LiveKey]) -> BTreeSet<u64> { BTreeSet::new() }
'''


def zec_reads(zec, light='', zsim=''):
    """read checks: the lane's tick holds the retire; zec-light and the simulator name each note's address as vault_address does"""
    tick = optional(method, zec, 'tick')
    held = 'let held = self.keep_closed(node, coin, &views);' in tick and '.difference(&held)' in tick
    received = optional(method, light, 'vault_received')
    made = optional(top_fn, light, 'vault_address')
    named = ('let fvk = if v["addresses"].as_bool() == Some(true) { Some(vault_fvk(v)?) } else { None };' in received
             and 'fvk.address(d, orchard::keys::Scope::External)' in received
             and 'UnifiedAddress::from_receivers(Some(a), None, None, None, None).map(|u| u.encode(&self.params))' in received
             and '"address": address_of(&d)' in received
             and 'address_at(' in made and 'orchard::keys::Scope::External' in made
             and 'UnifiedAddress::from_receivers(Some(a), None, None, None, None)' in made and 'ua.encode(params)' in made
             and '"vault_received" => vault.keyed(p, false)?.vault_received(p),' in light)
    sim = ('(p["addresses"].as_bool() == Some(true)).then(|| ZecChain::address_text(Owner::Vault(k), n.diversifier))' in zsim
           and '"address": address,' in zsim
           and 'let a = Self::address_text(owner, div);' in zsim)
    return held, named, sim


def public(text):
    """the lane's private methods, callable by the test (visibility only; the bodies are the revision's own)"""
    return re.sub(r'^    fn ', '    pub fn ', text, flags=re.M)


def mint_retire(node_rs):
    body = grab(node_rs, r'^        if let Some\(d\) = from_published\.as_ref\(\) \{\n.*?^        \}\n', 'the mint apply\'s watch retirement')
    return body.replace('from_published.as_ref()', 'from_published.as_ref()', 1)


def reads(texts):
    sol, eth, node_rs = texts['sol'], texts['eth'], texts['node']
    drop = optional(method, sol, 'drop_swept')
    sol_sites = sol.count('self.drop_swept(&tag);') == 3 and sol.count('self.book.deposits.remove(') == 1 and 'self.book.deposits.remove(tag);' in drop
    settle = optional(method, eth, 'settle')
    costs = optional(method, sol, 'costs_tick')
    releases = 'self.release_swept(node, coin.coin_ledger);' in settle and 'self.release_swept(node, coin);' in costs
    retire = '.address_kind.retire(&d.reserve_address);' in node_rs
    return sol_sites, releases, retire


def build(rev, sabotage=''):
    texts = {k: src(rev, p) for k, p in FILES.items()}
    # Older revisions implemented the methods in the ledger. In the split tree
    # extract the actual core impl, excluding the trait's declaration. Only
    # method visibility changes in the isolated harness.
    if 'pub mod deposit_watch;' in src(rev, NODE + 'core_lib.rs'):
        impl = src(rev, NODE + 'deposit_watch.rs').split('impl DepositWatch for AddressKind {', 1)[1]
        texts['assets'] = re.sub(r'^    fn ', '    pub fn ', impl, flags=re.M)
    for item in filter(None, sabotage.split('|||')):
        f, pair = item.split(':', 1)
        a, b = pair.split('=>>')
        a, b = a.replace('\\n', '\n'), b.replace('\\n', '\n')
        if a not in texts[f]:
            raise SystemExit(f'sabotage text not found in {f}: {a!r}')
        texts[f] = texts[f].replace(a, b)
    peg, node_rs, files, eth, sol, ethw, solw = (texts[k] for k in ('peg', 'node', 'files', 'eth', 'sol', 'ethw', 'solw'))
    swept = optional(grab, files, r'^/// ⭐ A-F351 — THE SWEPT DEPOSITS.*?^impl SweptDeposits \{.*?^}\n', 'SweptDeposits')
    swept += optional(top_fn, files, 'salvage_ids') if swept else ''
    node_methods = ''.join(optional(method, node_rs, n) for n in ('queue_own_release', 'deposit_swept_release', 'queue_deposit_swept', 'apply_release_confirm'))
    # A-F375: what the real queue_own_release and apply_release_confirm call (absent before it): the REAL prune and fold mark,
    # the node's tip and its payout-final height SIMULATED as its tick, and no file (this harness restarts no custodian)
    if 'release_kept' in node_methods:
        node_methods += (method(node_rs, 'release_kept_prune') + optional(method, node_rs, 'release_folded_here')
                         + '        pub fn tip_height(&self) -> u64 { self.tick }\n        pub fn payout_final_height(&self) -> u64 { self.tick }\n'
                         + '        fn release_kept_save(&self) {}\n')
    if 'fn deposit_swept_release' not in node_methods:
        node_methods += OLD_NODE
    watch = lambda w: ''.join(optional(top_fn, w, n) for n in ('key_of', 'watch_issued_reserve', 'retire_reserve_watch', 'retire_deposit_id', 'confirmed_pending_cached', 'reading'))
    ethw_fns, solw_fns = watch(ethw), watch(solw)
    ethw_fns += '' if 'fn retire_deposit_id' in ethw_fns else OLD_RETIRE_ID
    solw_fns += '' if 'fn retire_deposit_id' in solw_fns else OLD_RETIRE_ID
    lane_release = lambda text: optional(method, text, 'release_swept') or OLD_LANE_RELEASE
    retire = optional(method, texts['assets'], 'retire')
    zec, value, light, zsim = (texts[k] for k in ('zec', 'value', 'light', 'zsim'))
    zec_free = optional(top_fn, zec, 'minted_deposits')
    zec_fns = public(optional(method, zec, 'keep_closed')) or OLD_KEEP_CLOSED
    mintable = (method(node_rs, 'vault_keys_mintable') + method(node_rs, 'vault_key_window_ticks')
                + method(value, 'zec_reserve_address_is_vaults_own'))
    sol_sites, releases, retire_read = reads(texts)
    sr = ''.join(f'    t.check("{k}", {str(v).lower()}, "{what}: {v}".to_string());\n' for k, v, what in (
        ('SR1', sol_sites, "the SOL lane's three sweep sites call drop_swept, the book's only deposit removal"),
        ('SR2', releases, "the ether lane's settle and the SOL lane's cost step name the swept deposits in their releases"),
        ('SR3', retire_read, "the mint's apply retires through AddressKind::retire"),
        ('SR4', zec_reads(zec)[0], "the ZEC lane holds a closed key's retire until its minted deposits are kept (tick)"),
        ('SR5', zec_reads(zec, light)[1], "zec-light names each note's address in vault_address's spelling (the receiver alone, external scope), keyed by the call's key"),
        ('SR6', zec_reads(zec, light, zsim)[2], "the Zcash simulator's vault_received names each note's address in its vault_address spelling")))
    parts = {
        '//DECODE_EXACT': top_fn(texts['obj'], 'decode_exact'),
        '//PEG_FNS': top_fn(peg, 'deposit_release_key') + top_fn(peg, 'deposit_id_for_reserve_address'),
        '//PEG_METHODS': ''.join(method(peg, n) for n in ('authorize_deposit_release', 'release_pending', 'deposit_minted', 'release_confirm')),
        '//ETHW_CACHE': grab(ethw, r'^#\[derive\(Default\)\]\nstruct DepositCache \{.*?^}\n', 'the ether cache'),
        '//ETHW_FNS': ethw_fns,
        '//SOLW_CACHE': grab(solw, r'^#\[derive\(Default\)\]\nstruct DepositCache \{.*?^}\n', 'the SOL cache'),
        '//SOLW_FNS': solw_fns,
        '//RETIRE': retire,
        '//SWEPT': swept or OLD_SWEPT,
        '//RELEASE_BOOK_MAX': grab(node_rs, r'^    pub const RELEASE_BOOK_MAX: usize = \d+;\n', 'RELEASE_BOOK_MAX'),
        '//NODE_METHODS': node_methods,
        '//MINT_RETIRE': mint_retire(node_rs),
        '//ETH_FNS': public(method(eth, 'prune_swept') + lane_release(eth)),
        '//SOL_FNS': public(method(sol, 'keep_cost') + optional(method, sol, 'drop_swept') + lane_release(sol)),
        '//SR': sr,
        '//ZEC_FREE': zec_free,
        '//ZEC_FNS': zec_fns,
        '//MINTABLE': mintable,
    }
    prog = PRELUDE
    for mark, body in parts.items():
        prog = prog.replace(mark, body)
    return prog


def run(rev='WORK', sabotage=''):
    t = time.monotonic()
    externs = []
    for name, (file, digest) in ARCHIVES.items():
        p = PIN / file
        if hashlib.sha256(p.read_bytes()).hexdigest()[:16] != digest:
            print(f'the {name} archive is not the pinned one')
            return 2
        externs += ['--extern', f'{name}={p}']
    prog = build(rev, sabotage)
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'c.rs').write_text(prog)
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', '-O', '-L', 'dependency=' + str(PIN), *externs, 'c.rs', '-o', 'c'], cwd=tmp, capture_output=True, text=True, timeout=120)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
            return 2
        r = subprocess.run(['./c'], cwd=tmp, capture_output=True, text=True, timeout=20)
        print(r.stdout, end='')
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t) * 1000)} ms (keystore, the vault\'s signatures, the foreign '
          f'chains\' readings, address texts and the other coins\' watchers SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
