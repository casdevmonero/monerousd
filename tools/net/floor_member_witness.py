#!/usr/bin/env python3
"""A-F341 v16 (lane claude-bridge, 2026-12-15; Codex review of 1253e4617, REVIEW 75a86fb22a5c018f: "Recovery without a new payout or
handover remains open") — isolated proof that a coin lane whose settlement record was lost beside its book recovers with NO payout
and NO hand-over: a witness THIS NODE PAYS FOR ITSELF.

Why a witness is evidence, and why it must be fresh. A record is read once, at open, so it is lost only between runs; every leg the
book dropped before was paid in a block this node's source showed final before this run began. Nothing read from a source alone can
tell a source that lags (or was restored to an older state) from one that does not, so the evidence must be something only this run
could have made: a transaction first made in this run is mined after every payment the lost record covered, and a source that shows
it final has reached past the lost high-water mark (v15). A vault with no payout or hand-over to make has no such transaction, so
the node makes one, paid from its OWN account on the coin's chain, never the vault's: every reserve reading stays exactly as it was
(Codex REVIEW b82fd675d0d9f798 refused a vault self-transfer for its unbooked fee).
  ETH  a transfer of nothing from this custodian's own Ethereum account (the one that already pays every send's gas) to itself,
       signed with a nonce the OS freshened (eth_vault::sign_fresh): a dropped one sent again on the same nonce is a different
       transaction, never an earlier run's;
  SOL  a transfer of nothing from this node's own Solana account (node_files::witness_seed, beside the book) to an account named by
       bytes the OS drew, at the latest blockhash: no earlier run made that message;
  ZEC  a payment of WITNESS_ZAT from this node's own zec-light wallet (made from the same kind of seed) to its own address (only the
       fee is spent), its Orchard randomness drawn in this run; mined CONFIRMATIONS deep in that wallet's view.
Each lane sends one only while its floor is unknown and no transaction of its own is in flight, keeps one in flight, sends again
only once the first can no longer land, and an account short of its fee is named and stays held, as before.

Extracted from the revision: everything floor_witness.py extracts (the floor, the record, Ethereum's signer and envelope), plus
node_files.rs Witness and witness_seed; eth_payout.rs own_final, WITNESS_GAS, gas_ready, witness; sol.rs compact_u16, SYSTEM_PROGRAM,
transfer_message; sol_payout.rs FEE_PER_SIGNATURE, witness; zec_payout.rs hex, MARGINAL_ZAT, GRACE_ACTIONS, WITNESS_ZAT,
WITNESS_LAPSE, witness; zec_watch.rs CONFIRMATIONS. SIMULATED: the keystore, the OS random source, the Ethereum and Solana sources,
zec-light (its own wallet's answers), and Solana's Ed25519 signer (a keyed hash: one key and message, one signature; the real
message bytes are the revision's). A revision without v16 gets stand-ins that do what it did: no witness at all.

Claims:
  E1 ETH, floor unknown, nothing in flight: ONE witness, from this custodian's own account TO ITSELF, of nothing, no data, 21,000
     gas, at the account's next nonce and the plain fee cap, its signature recovering to that account; the floor stays unknown
  E2 one in flight: a receipt above the finalized block, or another transaction final, leaves it unknown and sends nothing more
  E3 its receipt final at 701 makes the floor known at 701 and durable (a restart reads it); a known floor sends nothing
  E4 a payout this node sent is in flight: no witness (that payout's own receipt recovers it)
  E5 a witness Ethereum dropped (no receipt, its nonce free again) lapses only then; the next is sent on the same nonce and is a
     DIFFERENT transaction (a fresh signature), never the dropped one again
  E6 an account short of the witness's gas, or empty, sends nothing and stays held
  (Codex REVIEW 56ff110f796c7060: an outstanding witness across a restart)
  E7 kept beside the book BEFORE it is handed to Ethereum; a restart restores it, sends no second, and recovers on it, durably
  E8 its record lost again after it was sent, and a new record saved before anything else: never restored beside it; a new one is sent
  E9 the record written again while it is outstanding (a leg paid at 720): restored with it, and the floor is known at 720, not 701
  E10 the record rewritten without it (an older build, or its own write failed): never restored beside those bytes
  E11 its note cannot be written: never handed over (no fee), nothing outstanding, held, before and after a restart; writable again: one
  E12 the finalized block used its nonce for another transaction: it lapses; merely pending, it does not
  S1 SOL, floor unknown: ONE witness: the revision's own transfer message of 0 lamports from this node's own account to an account
     that is neither it nor the vault's, at the latest blockhash, signed by that account; the floor stays unknown
  S2 not final with its blockhash valid: waits, nothing more sent; aged out unfinalized: lapses, and the next names another account
     (another signature)
  S3 finalized WITH AN ERROR at 320 (it landed): the floor is known at 320 and durable; a known floor sends nothing
  S4 an account holding its fee but not its fee and the rent-exempt minimum sends nothing; a round sent in flight sends nothing
  S5 the account is this node's own and stays so: the seed beside the book is made once and read back the same after a restart
  S6 kept before it is handed to Solana; a restart restores it, sends no second, and recovers on it, durably
  S7 its note cannot be written: never handed to Solana (no fee); writable again: one, kept first
  Z1 ZEC, floor unknown: the wallet made from the seed beside the book, synced, then ONE payment of WITNESS_ZAT to its own address
     through the custodians' servers; the floor stays unknown
  Z2 mined 9 deep: unknown; 10 deep at 1002: known at 1002 and durable
  Z3 unmined: in flight until the wallet scanned WITNESS_LAPSE past the height it was sent at, then lapsed and sent again
  Z4 a wallet short of the payment and its fee sends nothing; a zec-light that does not know `tx` leaves it unknown
  Z5 a known floor makes no wallet call at all; a round sent in flight neither
  Z7 a restart restores the witness zec-light named, sends no second, and recovers on it, durably
  Z8 its note cannot be written: zec-light built it, the node never hands it over (no fee), nothing outstanding, held
  Z9 the custodians' servers down at its first hand-over, then a restart: the same transaction handed over, never a second built
  Z6 a zec-light whose store holds another seed's wallet (the seed beside the book made again) is never asked its balance or address
     and never sends: the hold stays (zec-light's init refuses such a store, as its vault_init refuses another key's)
  N1-N3 an empty account (ETH, SOL) or wallet (ZEC) is named in the log, with what it needs
  N4 a witness that could not be kept is said so in the log, for each coin, and that it was not handed over
  SR the sites: ETH's settle, SOL's tick after its settle, ZEC's sweep after its settle call their witness; zec-light answers `tx` for
     its own wallet with the store reader every vault view uses, and its init refuses a store holding another seed's account

Usage: floor_member_witness.py [WORK|<rev>] [sabotage: file:a=>>b|||...]   (files: those of floor_witness.py, and solrs, watch, light)
"""
import hashlib
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import floor_witness as fw  # noqa: E402

MORE = {'solrs': fw.NODE + 'sol.rs', 'watch': fw.NODE + 'zec_watch.rs', 'light': 'monerousd-zec-light/src/main.rs'}
ARCHIVES = dict(fw.ARCHIVES, serde_json=('libserde_json-63dd260d21f32af9.rlib', 'fa82ebe2a07b72da'))

OLD_FLOOR = '''
/// this revision has no witness: stand-ins that hold nothing
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness { pub id: String, pub lapse: [u8; 32] }
pub fn witness_seed(book: &std::path::Path) -> Option<[u8; 32]> {
    let p = book.with_extension("witness");
    if let Ok(b) = std::fs::read(&p) { return <[u8; 32]>::try_from(b.as_slice()).ok(); }
    let mut s = [0u8; 32]; crate::oscall::os_random(&mut s).ok()?; std::fs::write(&p, s).ok()?; Some(s)
}
impl SettleFloor {
    pub fn wants_witness(&self) -> bool { false }
    pub fn witness_in_flight(&self) -> Option<Witness> { None }
    pub fn witness_sent(&mut self, _w: Witness, _book: &std::path::Path) -> bool { false }
    pub fn witness_lapsed(&mut self) {}
}
'''
OLD_ETH = '    pub fn witness(&mut self, _rows: &[Row], _rpc: &EthRpc, _n: u64) {}\n'
OLD_SOL = '    pub fn witness(&mut self, _rpc: &SolRpc) {}\n'
OLD_ZEC = '    pub fn witness(&mut self) {}\n'

PROGRAM = r'''
mod eth_rpc {
    /// the address in gas_ready's line
    pub fn hex0x(b: &[u8]) -> String { format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()) }
}

mod zec_watch {
//WATCH
    /// SIMULATED: the custodians' servers this node's views read
    pub fn servers() -> Vec<String> { vec!["https://one".into(), "https://two".into(), "https://three".into()] }
}

mod sol {
//SOLMSG
    /// SIMULATED: Solana's Ed25519 signer (a keyed hash: one key and one message give one signature)
    pub fn public_key(seed: &[u8; 32]) -> [u8; 32] { *blake3::Hasher::new_derive_key("sim sol key").update(seed).finalize().as_bytes() }
    pub fn address(pk: &[u8; 32]) -> String { pk.iter().map(|b| format!("{b:02x}")).collect() }
    /// SIMULATED: a signature's id as the simulated source names it (Base58 on Solana)
    pub fn signature_id(signature: &[u8; 64]) -> String { signature.iter().map(|b| format!("{b:02x}")).collect() }
    pub fn sign_transaction(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        let mut sig = [0u8; 64];
        blake3::Hasher::new_keyed(&public_key(seed)).update(seed).update(message).finalize_xof().fill(&mut sig);
        let mut tx = vec![1u8];
        tx.extend_from_slice(&sig);
        tx.extend_from_slice(message);
        tx
    }
}

mod ethlane {
    use crate::eth_vault::{self, Address};
    use crate::node_files::SettleFloor;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    pub struct Receipt { pub block_number: u64, pub success: bool }
    /// SIMULATED Ethereum source: receipts by hash, the account's next nonce, its balance, the fees, what it was sent
    #[derive(Default)]
    pub struct EthRpc { pub receipts: BTreeMap<[u8; 32], u64>, pub pending: RefCell<u64>, pub finalized_nonce: RefCell<u64>, pub balance: u128, pub base: u128, pub tip: u128, pub sent: RefCell<Vec<Vec<u8>>>, pub watch: RefCell<Option<PathBuf>>, pub kept_first: RefCell<Vec<bool>> }
    impl EthRpc {
        pub fn receipt(&self, h: &[u8; 32]) -> Result<Option<Receipt>, String> { Ok(self.receipts.get(h).map(|b| Receipt { block_number: *b, success: true })) }
        pub fn chain_id(&self) -> Result<u64, String> { Ok(11_155_111) }
        pub fn fees(&self) -> Result<(u128, u128), String> { Ok((self.base, self.tip)) }
        pub fn nonce_pending(&self, _who: &Address) -> Result<u64, String> { Ok(*self.pending.borrow()) }
        pub fn nonce_finalized(&self, _who: &Address) -> Result<u64, String> { Ok(*self.finalized_nonce.borrow()) }
        pub fn balance_latest(&self, _who: &Address) -> Result<u128, String> { Ok(self.balance) }
        pub fn send_raw(&self, raw: &[u8]) -> Result<[u8; 32], String> {
            self.sent.borrow_mut().push(raw.to_vec());
            if let Some(b) = &*self.watch.borrow() { self.kept_first.borrow_mut().push(b.with_extension("witnessing").exists()); }
            *self.pending.borrow_mut() += 1;
            Ok(crate::eth_tx::tx_hash(raw))
        }
    }
//OWN_FINAL
    pub struct SignerSet;
    pub struct Row { pub current: bool, pub set: SignerSet, pub addr: Address }
    thread_local! { pub static KEY: std::cell::Cell<[u8; 32]> = std::cell::Cell::new([7; 32]); }
    fn own_key(_set: &SignerSet) -> Option<([u8; 32], u32)> { Some((KEY.with(|k| k.get()), 1)) }
    pub struct Slot { pub sent: Option<[u8; 32]> }
//WITNESS_GAS
    pub struct Lane { pub floor: SettleFloor, pub slots: BTreeMap<[u8; 32], Slot>, pub book_path: PathBuf }
    impl Lane {
//GAS_READY
//EWITNESS
    }
}

mod sollane {
    use crate::node_files::SettleFloor;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
//FEE
    /// SIMULATED Solana source: finalized signatures, aged blockhashes, balances, the rent-exempt minimum, what it was sent
    #[derive(Default)]
    pub struct SolRpc { pub finalized: BTreeMap<String, (bool, u64)>, pub aged: BTreeSet<[u8; 32]>, pub balances: BTreeMap<String, u64>, pub rent: u64, pub blockhash: RefCell<[u8; 32]>, pub sent: RefCell<Vec<Vec<u8>>>, pub kept_first: RefCell<Vec<bool>> }
    impl SolRpc {
        pub fn balance(&self, addr: &str, commitment: &str) -> Result<u64, String> { if commitment != "finalized" { return Err("not final".into()); } Ok(*self.balances.get(addr).unwrap_or(&0)) }
        pub fn rent_exempt_min(&self) -> Result<u64, String> { Ok(self.rent) }
        pub fn latest_blockhash(&self) -> Result<[u8; 32], String> { Ok(*self.blockhash.borrow()) }
        pub fn blockhash_valid(&self, b: &[u8; 32]) -> Result<bool, String> { Ok(!self.aged.contains(b)) }
        pub fn signature_finalized(&self, sig: &str) -> Result<Option<(bool, u64)>, String> { Ok(self.finalized.get(sig).copied()) }
        pub fn send(&self, tx: &[u8]) -> Result<String, String> { self.sent.borrow_mut().push(tx.to_vec()); self.kept_first.borrow_mut().push(book_path().with_extension("witnessing").exists()); Ok(tx[1..65].iter().map(|b| format!("{b:02x}")).collect()) }
    }
    thread_local! { pub static BOOK: RefCell<std::path::PathBuf> = RefCell::new(std::path::PathBuf::new()); }
    pub fn book_path() -> std::path::PathBuf { BOOK.with(|b| b.borrow().clone()) }
    pub struct Slot { pub sent: Option<String> }
    pub struct Lane { pub floor: SettleFloor, pub slots: BTreeMap<[u8; 32], Slot> }
    impl Lane {
//SWITNESS
    }
}

mod zeclane {
    use crate::node_files::SettleFloor;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
//ZCONSTS
//ZHEX
    /// SIMULATED zec-light: this node's own wallet (its seed, tip, scanned height, spendable zatoshis, its transactions' heights)
    #[derive(Default)]
    pub struct Light { pub knows_tx: bool, pub seed: Option<String>, pub tip: u64, pub scanned: u64, pub spendable: u64, pub txs: BTreeMap<String, Option<u64>>, pub calls: Vec<(String, serde_json::Value)>, pub sends: u32, pub down: bool, pub handed: Vec<(String, bool)> }
    thread_local! {
        pub static LIGHT: RefCell<Light> = RefCell::new(Light::default());
        pub static BOOK: RefCell<std::path::PathBuf> = RefCell::new(std::path::PathBuf::new());
    }
    pub fn book_path() -> std::path::PathBuf { BOOK.with(|b| b.borrow().clone()) }
    fn view_call(method: &str, params: serde_json::Value) -> Option<serde_json::Value> {
        LIGHT.with(|l| {
            let mut l = l.borrow_mut();
            l.calls.push((method.to_string(), params.clone()));
            match method {
                "init" => { let s = params["seed_hex"].as_str()?.to_string(); if l.seed.as_ref().is_some_and(|x| *x != s) { return None; } l.seed.get_or_insert(s); Some(serde_json::json!({ "address": "u1own" })) }
                "sync" => Some(serde_json::json!({ "tip": l.tip })),
                "tx" if l.knows_tx => { let m = l.txs.get(params["txid"].as_str()?).copied().flatten(); Some(serde_json::json!({ "mined_height": m, "tip": l.tip, "scanned_height": l.scanned })) }
                "balance" => Some(serde_json::json!({ "spendable_zat": l.spendable, "arriving_zat": 0, "scanned_height": l.scanned })),
                "address" => Some(serde_json::json!({ "address": "u1own" })),
                "send" => {
                    if params["seed_hex"].as_str() != l.seed.as_deref() { return None; }
                    l.sends += 1;
                    let id = format!("tx{}", l.sends);
                    l.txs.insert(id.clone(), None);
                    if params["prepare"].as_bool() != Some(true) {
                        let kept = book_path().with_extension("witnessing").exists();
                        l.handed.push((id.clone(), kept));
                    }
                    Some(serde_json::json!({ "txids": [id], "fee_zat": 10_000, "sent_zat": params["zat"] }))
                }
                "rebroadcast" => {
                    let id = params["txid"].as_str()?.to_string();
                    if l.down || !l.txs.contains_key(&id) || params["servers"].as_array().is_none_or(|a| a.len() != 3) { return None; }
                    let kept = book_path().with_extension("witnessing").exists();
                    l.handed.push((id.clone(), kept));
                    Some(serde_json::json!({ "txid": id }))
                }
                _ => None,
            }
        })
    }
    pub struct Slot { pub sent: Option<String> }
    pub struct Lane { pub floor: SettleFloor, pub slots: BTreeMap<[u8; 32], Slot> }
    impl Lane {
//ZWITNESS
    }
}

fn be(b: &[u8]) -> u128 { b.iter().fold(0u128, |a, x| (a << 8) | u128::from(*x)) }
/// one RLP item at the start of `b`: (its payload, the bytes it took)
fn rlp_one(b: &[u8]) -> (Vec<u8>, usize) {
    let p = b[0];
    let long = |l: usize| { let n = be(&b[1..1 + l]) as usize; (b[1 + l..1 + l + n].to_vec(), 1 + l + n) };
    match p {
        0x00..=0x7f => (vec![p], 1),
        0x80..=0xb7 => { let n = usize::from(p - 0x80); (b[1..1 + n].to_vec(), 1 + n) }
        0xb8..=0xbf => long(usize::from(p - 0xb7)),
        0xc0..=0xf7 => { let n = usize::from(p - 0xc0); (b[1..1 + n].to_vec(), 1 + n) }
        _ => long(usize::from(p - 0xf7)),
    }
}
fn rlp_items(b: &[u8]) -> Vec<Vec<u8>> {
    let (inner, _) = rlp_one(b);
    let (mut out, mut i) = (Vec::new(), 0);
    while i < inner.len() { let (x, n) = rlp_one(&inner[i..]); out.push(x); i += n; }
    out
}
fn word(b: &[u8]) -> [u8; 32] { let mut w = [0u8; 32]; w[32 - b.len()..].copy_from_slice(b); w }

struct T { failed: u32 }
impl T {
    fn check(&mut self, name: &str, ok: bool, what: String) {
        println!("{} {name}: {what}", if ok { "PASS" } else { "FAIL" });
        if !ok { self.failed += 1; }
    }
}

fn main() {
    let mut t = T { failed: 0 };
    let dir = std::env::temp_dir().join(format!("floor-member-witness-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let book = |name: &str| { let b = dir.join(name); std::fs::write(&b, b"a book").unwrap(); b };

    // ---------------- ETH ----------------
    let key = [7u8; 32];
    let me = eth_vault::address_of_secret(&key).unwrap();
    let vault = [0xa1u8; 20];
    let rows = vec![ethlane::Row { current: true, set: ethlane::SignerSet, addr: vault }];
    let ebook = book("eth-book.bin");
    let mut rpc = ethlane::EthRpc { balance: 1_000_000_000_000_000_000, base: 30_000_000_000, tip: 2_000_000_000, ..Default::default() };
    *rpc.pending.borrow_mut() = 5;
    *rpc.watch.borrow_mut() = Some(ebook.clone());
    let mut e = ethlane::Lane { floor: SettleFloor::open(&ebook), slots: BTreeMap::new(), book_path: ebook.clone() };
    e.floor.settled(640);
    e.witness(&rows, &rpc, 700);
    let sent = rpc.sent.borrow().clone();
    let shape = sent.len() == 1 && sent[0][0] == 2 && {
        let i = rlp_items(&sent[0][1..]);
        let tx = eth_tx::Tx1559 { chain_id: 11_155_111, nonce: 5, max_priority_fee_per_gas: 2_000_000_000, max_fee_per_gas: 62_000_000_000, gas_limit: 21_000, to: Some(me), value: 0, data: vec![] };
        i.len() == 12 && i[5] == me.to_vec() && be(&i[6]) == 0 && i[7].is_empty() && be(&i[4]) == 21_000 && be(&i[1]) == 5 && be(&i[3]) == 62_000_000_000
            && eth_vault::recover(&tx.signing_digest(), 27 + i[9].first().copied().unwrap_or(0), &word(&i[10]), &word(&i[11])) == Some(me)
    };
    let w1 = e.floor.witness_in_flight();
    t.check("E1", shape && e.floor.reading().is_none() && w1.as_ref().is_some_and(|w| sent.first().is_some_and(|s| w.lapse == eth_tx::tx_hash(s))),
        format!("one witness from this custodian's own account to itself, of nothing, no data, 21,000 gas, at its next nonce and the plain cap, signed by it: {shape} ({} sent); the floor {:?}", sent.len(), e.floor.reading()));
    let h1 = w1.map(|w| w.lapse).unwrap_or_default();
    rpc.receipts.insert(h1, 701);
    rpc.receipts.insert([9; 32], 650);
    e.witness(&rows, &rpc, 700);
    t.check("E2", rpc.sent.borrow().len() == 1 && e.floor.reading().is_none(),
        format!("in flight, its receipt above the finalized block and another transaction final: {} sent, the floor {:?}", rpc.sent.borrow().len(), e.floor.reading()));
    e.witness(&rows, &rpc, 701);
    let (known, restarted) = (e.floor.reading(), SettleFloor::open(&ebook).reading());
    e.witness(&rows, &rpc, 800);
    t.check("E3", known == Some(701) && restarted == Some(701) && rpc.sent.borrow().len() == 1 && e.floor.witness_in_flight().is_none(),
        format!("final at 701: known at {known:?}, a restart reads {restarted:?}; known, it sends nothing more ({} sent)", rpc.sent.borrow().len()));

    let mut busy = ethlane::Lane { floor: SettleFloor::open(&book("eth-busy.bin")), slots: BTreeMap::new(), book_path: dir.join("eth-busy.bin") };
    busy.slots.insert([1; 32], ethlane::Slot { sent: Some([2; 32]) });
    let before = rpc.sent.borrow().len();
    busy.witness(&rows, &rpc, 800);
    t.check("E4", rpc.sent.borrow().len() == before && busy.floor.witness_in_flight().is_none(),
        format!("a payout it sent in flight: no witness ({} sent)", rpc.sent.borrow().len() - before));

    let mut drop = ethlane::Lane { floor: SettleFloor::open(&book("eth-drop.bin")), slots: BTreeMap::new(), book_path: dir.join("eth-drop.bin") };
    *rpc.pending.borrow_mut() = 9;
    drop.witness(&rows, &rpc, 800);
    let a = drop.floor.witness_in_flight();
    drop.witness(&rows, &rpc, 800);
    let still = drop.floor.witness_in_flight() == a && a.is_some();
    *rpc.pending.borrow_mut() = 9;
    drop.witness(&rows, &rpc, 800);
    let lapsed = drop.floor.witness_in_flight().is_none();
    drop.witness(&rows, &rpc, 800);
    let b = drop.floor.witness_in_flight();
    let nonces: Vec<u128> = rpc.sent.borrow()[before..].iter().map(|r| be(&rlp_items(&r[1..])[1])).collect();
    t.check("E5", still && lapsed && a.is_some() && b.is_some() && a.as_ref().map(|w| w.lapse) != b.as_ref().map(|w| w.lapse) && nonces == vec![9, 9],
        format!("in flight while its nonce is held: {still}; dropped (no receipt, nonce free again): lapsed {lapsed}; sent again on nonces {nonces:?}, a different transaction: {}", a.as_ref().map(|w| w.lapse) != b.as_ref().map(|w| w.lapse)));

    let poor = ethlane::EthRpc { balance: 21_000 * 62_000_000_000 - 1, base: 30_000_000_000, tip: 2_000_000_000, ..Default::default() };
    let mut short = ethlane::Lane { floor: SettleFloor::open(&book("eth-short.bin")), slots: BTreeMap::new(), book_path: dir.join("eth-short.bin") };
    short.witness(&rows, &poor, 800);
    let empty = ethlane::EthRpc { balance: 0, base: 30_000_000_000, tip: 2_000_000_000, ..Default::default() };
    short.witness(&rows, &empty, 800);
    t.check("E6", poor.sent.borrow().is_empty() && empty.sent.borrow().is_empty() && short.floor.reading().is_none(),
        format!("one wei short of the witness's gas, then an empty account: {} sent, the floor {:?}", poor.sent.borrow().len() + empty.sent.borrow().len(), short.floor.reading()));

    // ---------------- an outstanding witness across a restart (Codex REVIEW 56ff110f796c7060) ----------------
    let fresh_rpc = || { let r = ethlane::EthRpc { balance: 1_000_000_000_000_000_000, base: 30_000_000_000, tip: 2_000_000_000, ..Default::default() }; *r.pending.borrow_mut() = 20; r };
    let lane_at = |b: &std::path::Path| ethlane::Lane { floor: SettleFloor::open(b), slots: BTreeMap::new(), book_path: b.to_path_buf() };
    // E7: a restart follows it, pays no second, and recovers on it
    let rbook = book("eth-restart.bin");
    let r7 = fresh_rpc();
    *r7.watch.borrow_mut() = Some(rbook.clone());
    let mut l7 = lane_at(&rbook);
    l7.floor.settled(650);
    l7.witness(&rows, &r7, 700);
    let w7 = l7.floor.witness_in_flight();
    std::mem::drop(l7);
    let mut l7 = lane_at(&rbook);
    let restored = l7.floor.witness_in_flight();
    l7.witness(&rows, &r7, 700);
    let one = r7.sent.borrow().len();
    let mut r7 = r7;
    r7.receipts.insert(w7.as_ref().map(|w| w.lapse).unwrap_or_default(), 690);
    l7.witness(&rows, &r7, 700);
    let (k7, again7) = (l7.floor.reading(), SettleFloor::open(&rbook));
    t.check("E7", w7.is_some() && restored == w7 && one == 1 && r7.kept_first.borrow().first() == Some(&true) && k7 == Some(690) && again7.reading() == Some(690) && again7.witness_in_flight().is_none(),
        format!("outstanding at a restart: restored {}, sent in all {one}, kept beside the book before it was handed over {:?}; final at 690: known at {k7:?}, a restart reads {:?} with nothing outstanding",
            restored == w7 && w7.is_some(), r7.kept_first.borrow().first(), again7.reading()));
    // E8: the record lost again after it was sent: never taken beside what replaced it; a new one is sent
    let b8 = book("eth-lost-again.bin");
    let r8 = fresh_rpc();
    let mut l8 = lane_at(&b8);
    l8.floor.settled(660);
    l8.witness(&rows, &r8, 700);
    let w8 = l8.floor.witness_in_flight();
    std::mem::drop(l8);
    let _ = std::fs::remove_file(b8.with_extension("floor"));
    // the lane saves a new record before it sends anything, then stops: the witness file still names the lost one
    let saved8 = lane_at(&b8).floor.write_before_book(&b8);
    let mut l8 = lane_at(&b8);
    let after8 = l8.floor.witness_in_flight();
    *r8.pending.borrow_mut() = 20;
    l8.witness(&rows, &r8, 700);
    t.check("E8", saved8 && w8.is_some() && after8.is_none() && r8.sent.borrow().len() == 2 && l8.floor.witness_in_flight() != w8,
        format!("its record lost again: restored {:?}; a new witness sent ({} in all)", after8.map(|w| w.id), r8.sent.borrow().len()));
    // E9: the record rewritten while it is outstanding (a leg paid at 720): it follows the record, and the floor counts 720
    let b9 = book("eth-follows.bin");
    let mut r9 = fresh_rpc();
    let mut l9 = lane_at(&b9);
    l9.witness(&rows, &r9, 700);
    let w9 = l9.floor.witness_in_flight();
    l9.floor.settled(720);
    let wrote = l9.floor.write_before_book(&b9);
    std::mem::drop(l9);
    let mut l9 = lane_at(&b9);
    let after9 = l9.floor.witness_in_flight();
    r9.receipts.insert(w9.as_ref().map(|w| w.lapse).unwrap_or_default(), 701);
    l9.witness(&rows, &r9, 701);
    t.check("E9", wrote && w9.is_some() && after9 == w9 && l9.floor.reading() == Some(720) && r9.sent.borrow().len() == 1,
        format!("a leg paid at 720 and the record written while it was outstanding: restored {}; final at 701: known at {:?} (never below what it saw)", after9 == w9 && w9.is_some(), l9.floor.reading()));
    // E10: the record rewritten without it (an older build, or its own write failed): never taken beside those bytes
    let b10 = book("eth-unbound.bin");
    let r10 = fresh_rpc();
    let mut l10 = lane_at(&b10);
    l10.witness(&rows, &r10, 700);
    let w10 = l10.floor.witness_in_flight();
    let other = node_files::SettleRecord { at: None, seen: 730, ..Default::default() };
    let rewrote = node_files::write_settle_floor(&b10, &other);
    std::mem::drop(l10);
    let after10 = lane_at(&b10).floor.witness_in_flight();
    t.check("E10", w10.is_some() && rewrote && after10.is_none(), format!("the record rewritten without it: restored {:?}", after10.map(|w| w.id)));
    // E11: its note cannot be written: outstanding in memory; a restart sends a new one (one more fee, never a wrong floor)
    let b11 = book("eth-unwritable.bin");
    std::fs::create_dir_all(b11.with_extension("witnessing")).unwrap();
    let r11 = fresh_rpc();
    let mut l11 = lane_at(&b11);
    l11.witness(&rows, &r11, 700);
    let none11 = r11.sent.borrow().len();
    let mem11 = l11.floor.witness_in_flight().is_some();
    std::mem::drop(l11);
    let mut l11 = lane_at(&b11);
    l11.witness(&rows, &r11, 700);
    let none11b = r11.sent.borrow().len();
    std::fs::remove_dir_all(b11.with_extension("witnessing")).unwrap();
    l11.witness(&rows, &r11, 700);
    t.check("E11", none11 == 0 && !mem11 && none11b == 0 && r11.sent.borrow().len() == 1 && l11.floor.witness_in_flight().is_some() && l11.floor.reading().is_none(),
        format!("its note unwritable: handed over {none11} (no fee), outstanding {mem11}; after a restart {none11b}; writable again: {} sent and outstanding", r11.sent.borrow().len()));
    // E12: its nonce used by another transaction in a finalized block: it can never land, so it lapses; still pending, it does not
    let b12 = book("eth-consumed.bin");
    let r12 = fresh_rpc();
    let mut l12 = lane_at(&b12);
    l12.witness(&rows, &r12, 700);
    *r12.pending.borrow_mut() = 21;
    *r12.finalized_nonce.borrow_mut() = 20;
    l12.witness(&rows, &r12, 700);
    let waits = l12.floor.witness_in_flight().is_some();
    *r12.finalized_nonce.borrow_mut() = 21;
    l12.witness(&rows, &r12, 700);
    t.check("E12", waits && l12.floor.witness_in_flight().is_none(),
        format!("pending with the finalized nonce at its own: waits {waits}; the finalized block used its nonce for another transaction: lapsed {}", l12.floor.witness_in_flight().is_none()));

    // ---------------- SOL ----------------
    let sbook = book("sol-book.bin");
    sollane::BOOK.with(|b| *b.borrow_mut() = sbook.clone());
    let seed = node_files::witness_seed(&sbook).unwrap();
    let from = sol::public_key(&seed);
    let svault = [0x5au8; 32];
    let mut srpc = sollane::SolRpc { rent: 890_880, ..Default::default() };
    *srpc.blockhash.borrow_mut() = [0x11; 32];
    srpc.balances.insert(sol::address(&from), 890_880 + 5_000);
    let mut s = sollane::Lane { floor: SettleFloor::open(&sbook), slots: BTreeMap::new() };
    s.floor.settled(300);
    s.witness(&srpc);
    let ssent = srpc.sent.borrow().clone();
    let to_of = |tx: &Vec<u8>| -> [u8; 32] { tx[65 + 36..65 + 68].try_into().unwrap() };
    let sshape = ssent.len() == 1 && {
        let to = to_of(&ssent[0]);
        ssent[0][65..] == sol::transfer_message(&from, &to, 0, &[0x11; 32])[..] && to != from && to != svault
            && ssent[0] == sol::sign_transaction(&seed, &ssent[0][65..])
    };
    let sw = s.floor.witness_in_flight();
    t.check("S1", sshape && s.floor.reading().is_none() && sw.as_ref().is_some_and(|w| w.lapse == [0x11; 32]),
        format!("one witness: the revision's transfer of 0 lamports from this node's own account to another account, at the latest blockhash, signed by it: {sshape}; the floor {:?}", s.floor.reading()));
    s.witness(&srpc);
    let waited = srpc.sent.borrow().len() == 1;
    srpc.aged.insert([0x11; 32]);
    *srpc.blockhash.borrow_mut() = [0x22; 32];
    s.witness(&srpc);
    let slapsed = s.floor.witness_in_flight().is_none();
    s.witness(&srpc);
    let ssent = srpc.sent.borrow().clone();
    let other = ssent.len() == 2 && to_of(&ssent[0]) != to_of(&ssent[1]) && ssent[0][1..65] != ssent[1][1..65] && ssent[1][65..] == sol::transfer_message(&from, &to_of(&ssent[1]), 0, &[0x22; 32])[..];
    t.check("S2", waited && slapsed && other,
        format!("not final, blockhash valid: waits {waited}; aged out unfinalized: lapsed {slapsed}; the next names another account with another signature at the new blockhash: {other}"));
    let sig2 = s.floor.witness_in_flight().map(|w| w.id).unwrap_or_default();
    srpc.finalized.insert(sig2, (false, 320));
    s.witness(&srpc);
    let (sknown, srestart) = (s.floor.reading(), SettleFloor::open(&sbook).reading());
    s.witness(&srpc);
    t.check("S3", sknown == Some(320) && srestart == Some(320) && srpc.sent.borrow().len() == 2,
        format!("finalized with an error at 320 (it landed): known at {sknown:?}, a restart reads {srestart:?}; known, nothing more sent ({})", srpc.sent.borrow().len()));
    let s4book = book("sol-poor.bin");
    sollane::BOOK.with(|b| *b.borrow_mut() = s4book.clone());
    let pseed = node_files::witness_seed(&s4book).unwrap();
    let prpc = sollane::SolRpc { rent: 890_880, ..Default::default() };
    let mut prpc = prpc;
    prpc.balances.insert(sol::address(&sol::public_key(&pseed)), 890_880 + 4_999);
    let mut sp = sollane::Lane { floor: SettleFloor::open(&s4book), slots: BTreeMap::new() };
    sp.witness(&prpc);
    prpc.balances.remove(&sol::address(&sol::public_key(&pseed)));
    sp.witness(&prpc);
    let poor_none = prpc.sent.borrow().is_empty();
    prpc.balances.insert(sol::address(&sol::public_key(&pseed)), 10_000_000);
    sp.slots.insert([3; 32], sollane::Slot { sent: Some("a round".into()) });
    sp.witness(&prpc);
    t.check("S4", poor_none && prpc.sent.borrow().is_empty() && sp.floor.reading().is_none(),
        format!("one lamport short of fee and rent-exempt minimum, then an empty account: nothing sent {poor_none}; a round sent in flight: {} sent", prpc.sent.borrow().len()));
    let s6book = book("sol-restart.bin");
    sollane::BOOK.with(|b| *b.borrow_mut() = s6book.clone());
    let s6seed = node_files::witness_seed(&s6book).unwrap();
    let mut r6 = sollane::SolRpc { rent: 890_880, ..Default::default() };
    *r6.blockhash.borrow_mut() = [0x33; 32];
    r6.balances.insert(sol::address(&sol::public_key(&s6seed)), 10_000_000);
    let mut s6 = sollane::Lane { floor: SettleFloor::open(&s6book), slots: BTreeMap::new() };
    s6.witness(&r6);
    let w6 = s6.floor.witness_in_flight();
    std::mem::drop(s6);
    let mut s6 = sollane::Lane { floor: SettleFloor::open(&s6book), slots: BTreeMap::new() };
    let after6 = s6.floor.witness_in_flight();
    s6.witness(&r6);
    let one6 = r6.sent.borrow().len();
    r6.finalized.insert(w6.as_ref().map(|w| w.id.clone()).unwrap_or_default(), (true, 333));
    s6.witness(&r6);
    let s7book = book("sol-unwritable.bin");
    sollane::BOOK.with(|b| *b.borrow_mut() = s7book.clone());
    std::fs::create_dir_all(s7book.with_extension("witnessing")).unwrap();
    let s7seed = node_files::witness_seed(&s7book).unwrap();
    let mut r7s = sollane::SolRpc { rent: 890_880, ..Default::default() };
    *r7s.blockhash.borrow_mut() = [0x44; 32];
    r7s.balances.insert(sol::address(&sol::public_key(&s7seed)), 10_000_000);
    let mut s7 = sollane::Lane { floor: SettleFloor::open(&s7book), slots: BTreeMap::new() };
    s7.witness(&r7s);
    let none7 = r7s.sent.borrow().len();
    std::fs::remove_dir_all(s7book.with_extension("witnessing")).unwrap();
    s7.witness(&r7s);
    t.check("S7", none7 == 0 && r7s.sent.borrow().len() == 1 && r7s.kept_first.borrow().as_slice() == [true],
        format!("its note unwritable: handed over {none7} (no fee); writable again: {} sent, kept first {:?}", r7s.sent.borrow().len(), r7s.kept_first.borrow()));
    sollane::BOOK.with(|b| *b.borrow_mut() = s6book.clone());
    t.check("S6", w6.is_some() && after6 == w6 && one6 == 1 && r6.kept_first.borrow().first() == Some(&true) && s6.floor.reading() == Some(333) && SettleFloor::open(&s6book).reading() == Some(333),
        format!("outstanding at a restart: restored {}, sent in all {one6}, kept before it was handed over {:?}; finalized at 333: known at {:?}, durable",
            after6 == w6 && w6.is_some(), r6.kept_first.borrow().first(), s6.floor.reading()));
    let again = node_files::witness_seed(&sbook);
    t.check("S5", again == Some(seed) && std::fs::read(sbook.with_extension("witness")).ok().as_deref() == Some(&seed[..]),
        format!("the account's seed beside the book is made once and read back the same after a restart: {}", again == Some(seed)));

    // ---------------- ZEC ----------------
    let zbook = book("zec-book.bin");
    zeclane::BOOK.with(|b| *b.borrow_mut() = zbook.clone());
    zeclane::LIGHT.with(|l| { let mut l = l.borrow_mut(); l.knows_tx = true; l.tip = 1000; l.scanned = 1000; l.spendable = 11_000; });
    let mut z = zeclane::Lane { floor: SettleFloor::open(&zbook), slots: BTreeMap::new() };
    z.floor.settled(980);
    z.witness();
    let zseed: String = node_files::witness_seed(&zbook).unwrap().iter().map(|b| format!("{b:02x}")).collect();
    let (calls, sends) = zeclane::LIGHT.with(|l| (l.borrow().calls.clone(), l.borrow().sends));
    let names: Vec<&str> = calls.iter().map(|(m, _)| m.as_str()).collect();
    let pay = calls.iter().find(|(m, _)| m == "send").map(|(_, p)| p.clone()).unwrap_or_default();
    let handed = zeclane::LIGHT.with(|l| l.borrow().handed.clone());
    let zshape = names.first() == Some(&"init") && names.get(1) == Some(&"sync") && sends == 1 && calls[0].1["seed_hex"] == zseed.as_str()
        && pay["to"] == "u1own" && pay["zat"] == 1_000 && pay["seed_hex"] == zseed.as_str() && pay["servers"].as_array().is_some_and(|a| a.len() == 3)
        && pay["prepare"] == true && handed == vec![("tx1".to_string(), true)];
    t.check("Z1", zshape && z.floor.reading().is_none() && z.floor.witness_in_flight().is_some_and(|w| w.id == "tx1"),
        format!("its own wallet made from the seed beside the book and synced, then one payment of 1000 to its own address built without a broadcast, kept beside the book, then handed to the custodians' servers: {zshape} ({names:?}, handed {handed:?}); the floor {:?}", z.floor.reading()));
    zeclane::LIGHT.with(|l| { let mut l = l.borrow_mut(); l.txs.insert("tx1".into(), Some(1002)); l.scanned = 1010; });
    z.witness();
    let nine = z.floor.reading();
    zeclane::LIGHT.with(|l| l.borrow_mut().scanned = 1011);
    z.witness();
    let (zknown, zrestart) = (z.floor.reading(), SettleFloor::open(&zbook).reading());
    t.check("Z2", nine.is_none() && zknown == Some(1002) && zrestart == Some(1002),
        format!("mined at 1002, 9 deep: {nine:?}; 10 deep: known at {zknown:?}, a restart reads {zrestart:?}"));
    let z3book = book("zec-lapse.bin");
    zeclane::BOOK.with(|b| *b.borrow_mut() = z3book.clone());
    zeclane::LIGHT.with(|l| { let mut l = l.borrow_mut(); *l = zeclane::Light { knows_tx: true, tip: 1000, scanned: 1000, spendable: 50_000, ..Default::default() }; });
    let mut zl = zeclane::Lane { floor: SettleFloor::open(&z3book), slots: BTreeMap::new() };
    zl.witness();
    zeclane::LIGHT.with(|l| { let mut l = l.borrow_mut(); l.scanned = 1049; l.tip = 1049; });
    zl.witness();
    let held_on = zl.floor.witness_in_flight().is_some_and(|w| w.id == "tx1");
    zeclane::LIGHT.with(|l| { let mut l = l.borrow_mut(); l.scanned = 1050; l.tip = 1050; });
    zl.witness();
    let zlapsed = zl.floor.witness_in_flight().is_none();
    zl.witness();
    t.check("Z3", held_on && zlapsed && zl.floor.witness_in_flight().is_some_and(|w| w.id == "tx2"),
        format!("unmined, scanned 49 past: in flight {held_on}; 50 past: lapsed {zlapsed}; sent again: {:?}", zl.floor.witness_in_flight().map(|w| w.id)));
    let z4book = book("zec-poor.bin");
    zeclane::BOOK.with(|b| *b.borrow_mut() = z4book.clone());
    zeclane::LIGHT.with(|l| { *l.borrow_mut() = zeclane::Light { knows_tx: false, tip: 1000, scanned: 1000, spendable: 10_999, ..Default::default() }; });
    let mut zp = zeclane::Lane { floor: SettleFloor::open(&z4book), slots: BTreeMap::new() };
    zp.witness();
    zeclane::LIGHT.with(|l| l.borrow_mut().spendable = 0);
    zp.witness();
    let poor_sent = zeclane::LIGHT.with(|l| l.borrow().sends);
    zeclane::LIGHT.with(|l| l.borrow_mut().spendable = 50_000);
    zp.witness();
    zeclane::LIGHT.with(|l| { let mut l = l.borrow_mut(); l.txs.insert("tx1".into(), Some(1001)); l.scanned = 1100; });
    zp.witness();
    t.check("Z4", poor_sent == 0 && zp.floor.reading().is_none(),
        format!("one zatoshi short of the payment and its fee, then an empty wallet: {poor_sent} sent; a zec-light without `tx`, its witness mined 100 deep: the floor {:?}", zp.floor.reading()));
    zeclane::LIGHT.with(|l| { *l.borrow_mut() = zeclane::Light { knows_tx: true, tip: 1000, scanned: 1000, spendable: 50_000, ..Default::default() }; });
    let mut zk = zeclane::Lane { floor: SettleFloor::known(900), slots: BTreeMap::new() };
    zk.witness();
    let mut zb = zeclane::Lane { floor: SettleFloor::open(&book("zec-busy.bin")), slots: BTreeMap::new() };
    zb.slots.insert([4; 32], zeclane::Slot { sent: Some("a round".into()) });
    zb.witness();
    let ncalls = zeclane::LIGHT.with(|l| l.borrow().calls.len());
    t.check("Z5", ncalls == 0, format!("a known floor, then a round sent in flight: {ncalls} wallet calls"));
    let z7book = book("zec-restart.bin");
    zeclane::BOOK.with(|b| *b.borrow_mut() = z7book.clone());
    zeclane::LIGHT.with(|l| { *l.borrow_mut() = zeclane::Light { knows_tx: true, tip: 2000, scanned: 2000, spendable: 50_000, ..Default::default() }; });
    let mut z7 = zeclane::Lane { floor: SettleFloor::open(&z7book), slots: BTreeMap::new() };
    z7.witness();
    let w7z = z7.floor.witness_in_flight();
    std::mem::drop(z7);
    let mut z7 = zeclane::Lane { floor: SettleFloor::open(&z7book), slots: BTreeMap::new() };
    let after7z = z7.floor.witness_in_flight();
    z7.witness();
    let one7z = zeclane::LIGHT.with(|l| l.borrow().sends);
    zeclane::LIGHT.with(|l| { let mut l = l.borrow_mut(); l.txs.insert("tx1".into(), Some(2001)); l.scanned = 2010; });
    z7.witness();
    t.check("Z7", w7z.is_some() && after7z == w7z && one7z == 1 && z7.floor.reading() == Some(2001) && SettleFloor::open(&z7book).reading() == Some(2001),
        format!("outstanding at a restart: restored {}, sent in all {one7z}; mined 10 deep at 2001: known at {:?}, durable", after7z == w7z && w7z.is_some(), z7.floor.reading()));
    let z8book = book("zec-unwritable.bin");
    zeclane::BOOK.with(|b| *b.borrow_mut() = z8book.clone());
    std::fs::create_dir_all(z8book.with_extension("witnessing")).unwrap();
    zeclane::LIGHT.with(|l| { *l.borrow_mut() = zeclane::Light { knows_tx: true, tip: 3000, scanned: 3000, spendable: 50_000, ..Default::default() }; });
    let mut z8 = zeclane::Lane { floor: SettleFloor::open(&z8book), slots: BTreeMap::new() };
    z8.witness();
    let handed8 = zeclane::LIGHT.with(|l| l.borrow().handed.len());
    let out8 = z8.floor.witness_in_flight().is_none();
    t.check("Z8", handed8 == 0 && out8 && z8.floor.reading().is_none(),
        format!("its note unwritable: built, never handed over ({handed8} hand-overs: no fee), nothing outstanding {out8}, the floor {:?}", z8.floor.reading()));
    let z9book = book("zec-down.bin");
    zeclane::BOOK.with(|b| *b.borrow_mut() = z9book.clone());
    zeclane::LIGHT.with(|l| { *l.borrow_mut() = zeclane::Light { knows_tx: true, tip: 4000, scanned: 4000, spendable: 50_000, down: true, ..Default::default() }; });
    let mut z9 = zeclane::Lane { floor: SettleFloor::open(&z9book), slots: BTreeMap::new() };
    z9.witness();
    let first9 = zeclane::LIGHT.with(|l| l.borrow().handed.len());
    std::mem::drop(z9);
    zeclane::LIGHT.with(|l| l.borrow_mut().down = false);
    let mut z9 = zeclane::Lane { floor: SettleFloor::open(&z9book), slots: BTreeMap::new() };
    z9.witness();
    let (built9, handed9) = zeclane::LIGHT.with(|l| (l.borrow().sends, l.borrow().handed.clone()));
    zeclane::LIGHT.with(|l| { let mut l = l.borrow_mut(); l.txs.insert("tx1".into(), Some(4001)); l.scanned = 4010; });
    z9.witness();
    t.check("Z9", first9 == 0 && built9 == 1 && handed9 == vec![("tx1".to_string(), true)] && z9.floor.reading() == Some(4001),
        format!("servers down at its first hand-over ({first9} taken), then a restart: built {built9}, handed over {handed9:?}; mined 10 deep at 4001: known at {:?}", z9.floor.reading()));
    let z6book = book("zec-other.bin");
    zeclane::BOOK.with(|b| *b.borrow_mut() = z6book.clone());
    zeclane::LIGHT.with(|l| { *l.borrow_mut() = zeclane::Light { knows_tx: true, seed: Some("another seed's".into()), tip: 1000, scanned: 1000, spendable: 50_000, ..Default::default() }; });
    let mut zo = zeclane::Lane { floor: SettleFloor::open(&z6book), slots: BTreeMap::new() };
    zo.witness();
    let onames: Vec<String> = zeclane::LIGHT.with(|l| l.borrow().calls.iter().map(|(m, _)| m.clone()).collect());
    t.check("Z6", onames == vec!["init".to_string()] && zo.floor.reading().is_none() && zo.floor.witness_in_flight().is_none(),
        format!("a zec-light whose store holds another seed's wallet (its seed made again): calls {onames:?}, never its balance, address or a send; the floor {:?}", zo.floor.reading()));

//SR
    let _ = std::fs::remove_dir_all(&dir);
    println!("{} failed", t.failed);
    std::process::exit(i32::from(t.failed > 0));
}
'''


def build(rev, sabotage=''):
    texts = {k: fw.src(rev, v) for k, v in {**fw.FILES, **MORE}.items()}
    own = []
    for part in filter(None, sabotage.split('|||')):
        k, rest = part.split(':', 1)
        a, b = rest.split('=>>', 1)
        a, b = a.replace('\\n', '\n'), b.replace('\\n', '\n')
        if a not in texts[k]:
            raise SystemExit(f'sabotage text not found in {k}: {a!r}')
        texts[k] = texts[k].replace(a, b, 1)
        if k in fw.FILES:
            own.append(part)
    base = fw.build(rev, '|||'.join(own))
    base = base[:base.index('struct T { failed: u32 }')]
    if 'pub struct Witness {' not in base:
        base = base.replace('\n}\n\nmod eth_vault {', OLD_FLOOR + '\n}\n\nmod eth_vault {', 1)
    eth, sol, zec, solrs, watch, light = (texts[k] for k in ('eth', 'sol', 'zec', 'solrs', 'watch', 'light'))
    ew = fw.optional(fw.method, eth, 'witness') or OLD_ETH
    sw = fw.optional(fw.method, sol, 'witness') or OLD_SOL
    zw = fw.optional(fw.method, zec, 'witness') or OLD_ZEC
    pub = lambda m: m.replace('    fn witness(', '    pub fn witness(', 1)  # noqa: E731
    solmsg = (fw.grab(solrs, r'^const SYSTEM_PROGRAM: \[u8; 32\] = .*?;\n', 'SYSTEM_PROGRAM') + fw.top_fn(solrs, 'compact_u16')
              + fw.top_fn(solrs, 'transfer_message'))
    zconsts = ''.join(fw.grab(zec, rf'^pub const {n}: u64 = .*?;\n', n) for n in ('MARGINAL_ZAT', 'GRACE_ACTIONS'))
    zconsts += ''.join(fw.optional(fw.grab, zec, rf'^pub const {n}: u64 = .*?;\n', n) for n in ('WITNESS_ZAT', 'WITNESS_LAPSE'))
    ethsettle, soltick, zsweep = fw.optional(fw.method, eth, 'settle'), fw.optional(fw.method, sol, 'tick'), fw.optional(fw.method, zec, 'sweep_and_settle')
    cut = lambda name: light[light.index(name):light.index('\n    }\n', light.index(name))] if name in light else ''  # noqa: E731
    send_l, rebro_l = cut('    async fn send(&self'), cut('    async fn rebroadcast(&self')
    init_l = light[light.index('    async fn init(&self'):light.index('\n    }\n', light.index('    async fn init(&self'))]
    sr = {
        'SR1': ('self.witness(&rows, rpc, n);' in ethsettle, "ETH's settle calls its witness"),
        'SR2': ('self.settle(node, coin, &rpc); // CACHE-ONLY: settles this node\'s own book from its own source\n        self.witness(&rpc);' in soltick
                # A-F359 v3: the part moves settle first (`settle_all`), the burn rounds last, then the witness
                or ('self.settle_all(node, coin, &rpc); // CACHE-ONLY: settles this node\'s own book from its own source\n        self.witness(&rpc);' in soltick
                    and fw.optional(fw.method, sol, 'settle_all').rstrip().endswith('self.settle(node, coin, rpc);\n    }')),
                "SOL's tick calls its witness after its settle"),
        'SR3': ('self.settle(node, coin, &search, now_ms);\n        self.witness();' in zsweep, "ZEC's sweep calls its witness after its settle"),
        'SR5': ("this wallet's store holds another seed's account" in init_l and 'get_account_for_ufvk(&usk.to_unified_full_viewing_key())' in init_l
                and init_l.index('get_account_for_ufvk') < init_l.index('return self.address();'), "zec-light's init refuses a store holding another seed's account before it answers"),
        'SR6': ('let prepare = v["prepare"].as_bool() == Some(true);' in send_l and 'if !prepare {' in send_l and 'broadcast(&data, &servers).await?;' in send_l
                and '"rebroadcast" => w.rebroadcast(p).await,' in light and 'db.get_transaction(txid)' in rebro_l and 'broadcast(&data, &servers_of(v)).await?;' in rebro_l,
                "zec-light builds without a broadcast on prepare and hands a stored transaction over on rebroadcast"),
        'SR4': ('"tx" => w.vault_tx(p),' in light and 'SELECT mined_height FROM transactions WHERE txid = ?1' in fw.optional(fw.method, light, 'vault_tx')
                and 'block_fully_scanned()' in fw.optional(fw.method, light, 'vault_tx'), "zec-light answers `tx` for its own wallet with the store reader every vault view uses"),
    }
    srs = ''.join(f'    t.check("{n}", {str(v).lower()}, String::from("{w}: {v}"));\n' for n, (v, w) in sr.items())
    prog = (PROGRAM.replace('//WATCH', fw.grab(watch, r'^pub const CONFIRMATIONS: u64 = .*?;\n', 'CONFIRMATIONS')).replace('//SOLMSG', solmsg)
            .replace('//OWN_FINAL', fw.top_fn(eth, 'own_final')).replace('//WITNESS_GAS', fw.optional(fw.grab, eth, r'^pub const WITNESS_GAS: u64 = .*?;\n', 'WITNESS_GAS'))
            .replace('//GAS_READY', fw.method(eth, 'gas_ready')).replace('//EWITNESS', pub(ew))
            .replace('//FEE', fw.grab(sol, r'^pub const FEE_PER_SIGNATURE: u64 = .*?;\n', 'FEE_PER_SIGNATURE')).replace('//SWITNESS', pub(sw))
            .replace('//ZCONSTS', zconsts).replace('//ZHEX', fw.top_fn(zec, 'hex')).replace('//ZWITNESS', pub(zw)).replace('//SR\n', srs))
    return base + prog


def run(rev='WORK', sabotage=''):
    t = time.monotonic()
    externs = []
    for name, (file, digest) in ARCHIVES.items():
        p = fw.PIN / file
        if hashlib.sha256(p.read_bytes()).hexdigest()[:16] != digest:
            print(f'the {name} archive is not the pinned one')
            return 2
        externs += ['--extern', f'{name}={p}']
    prog = build(rev, sabotage)
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'c.rs').write_text(prog)
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', '-O', '-L', 'dependency=' + str(fw.PIN), *externs, 'c.rs', '-o', 'c'], cwd=tmp, capture_output=True, text=True, timeout=180)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
            return 2
        r = subprocess.run(['./c'], cwd=tmp, capture_output=True, text=True, timeout=20)
        out = r.stdout.splitlines()
        tail = out.pop() if out and out[-1].endswith(' failed') else ''
        print('\n'.join(out))
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
        named = {
            'N1': ('waits for gas: this custodian\'s Ethereum account 0x' in r.stderr and ' holds 0 wei ' in r.stderr, 'an empty Ethereum account is named in the log'),
            'N2': ("this node's own Solana account " in r.stderr and ' holds 0 lamports and a witness needs 895880: fund it' in r.stderr, 'an empty Solana account is named, with what it needs'),
            'N4': (all(f'[{c}-payout] \u26d4 its settlement record lost, the witness could not be kept beside the book, so it was not {v}' in r.stderr
                        for c, v in (('eth', 'sent'), ('sol', 'sent'), ('zec', 'handed over'))), 'a witness that could not be kept is said so, and not handed over'),
            'N3': ("this node's own Zcash wallet u1own holds Some(0) zatoshis and a witness needs 11000: fund it" in r.stderr, 'an empty Zcash wallet is named, with what it needs'),
        }
        extra = 0
        for n, (ok, what) in named.items():
            print(f"{'PASS' if ok else 'FAIL'} {n}: {what}: {ok}")
            extra += 0 if ok else 1
        failed = int(tail.split()[0]) + extra if tail else extra + 1
        print(f'{failed} failed')
        code = 1 if failed else r.returncode
    print(f'Isolated only {rev} exit {code} {int((time.monotonic() - t) * 1000)} ms (keystore, OS random source, the Ethereum and Solana '
          f'sources, zec-light and Solana\'s signer SIMULATED; the curve, keccak and RFC 6979 the pinned archives\' own)')
    return code


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
