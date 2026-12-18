#!/usr/bin/env python3
# Copyright (c) 2026, The MoneroUSD Protocol
# SPDX-License-Identifier: Apache-2.0
"""A-F352 + A-F353: WHAT A NODE WATCHES FOR A DEPOSIT, AND WHO JUDGES IT, isolated, wallet ask to watcher row and request vault.

D5 took the Bitcoin insert out of the deposit status read, because a caller's string there bought a permanent watch row and a
source read every sweep. The ether, SOL and ZEC arms of the same read registered whatever well-formed address was posted. And no
watch set outlives a restart, while the wallet gates its mint request on this read and never asks for its address again, so a
node restarted after it issued a Bitcoin address never watched it again. The fix: issuance registers every kind
(`Node::deposit_address_of`, through the one registrar `AddressKind::watch`); the status read registers an address only when it
re-derives as a vault's deposit address under the blind (and Bitcoin depositor key) the wallet now sends (`deposit_status_ask`).

A-F353: only a node with an ether or SOL source (a custodian's RPC) reads those coins, and only a vault member reads ZEC (its view
seed), yet the wallet gated every non-Monero request on its own node's read, which answered 0 as if it had looked; and a node outside
the ZEC vault refused the request at its own door (RESERVE_ADDRESS_NOT_OURS). The fix: the status read answers `observed`; the
wallet gates ether, SOL and ZEC only where observed (`gates_on_local_read`); a node that cannot judge a ZEC address seals the
request to the vault that cut it (`Node::request_vault`, proven by tools/net/zec_request_route.py).

Extracted byte for byte from the revision: the `/btc_deposit_status` route arm (rpc_http.rs); `json_str_field`, `json_num_field`,
`hex_decode`, `hex_val` (rpc_http_base.rs); `deposit_address_of` and `derive_deposit_address` (node/value.rs); `AddressKind::watch`
(deposit_watch.rs, formerly bridge_assets.rs); the wallet's `gates_on_local_read` (lib.rs; a
revision without it gates as its mint step's text does, `asset != "XMR"`, read by S5); `digest_to_lane_bytes`, `digest_from_lane_bytes` (spend_frontier.rs); the wallet's `deposit_status_ask`
(lib.rs; a revision without it asks with the text its mint step sends, read by S2). SIMULATED: the wallet's depositor key from its
saved words (`depositor_key_at`, readable or not), the address derivations (Bitcoin
leaf, Monero wallet, ether forwarder, Solana account, Zcash view), `vault_of_reserve_address` (Some exactly when that derivation
gives the address), `by_address` (by prefix), the five watchers (a set of addresses and a seeded reading each), and
`reserve_addresses` (which registers Bitcoin and Monero at issuance, as S1 reads the real one does).

  K0 the blind's lane bytes and hex round-trip through the extracted encoders
  I1 issuing an address registers it with its coin's watcher: BTC, XMR, ETH, SOL, ZEC
  R1 after a restart (every watch set empty) one poll of the wallet's ask through the route watches each coin's address again
  R2 a caller's string buys no sweep work: 9,000 well-formed addresses no vault derives, posted bare, add 0 rows
  R3 a wrong blind, a wrong depositor key or a malformed blind adds 0 rows, for every coin
  R4 the answer is the watcher's reading with or without a blind; an empty address answers unreachable and registers nothing
  W1 the wallet's ask carries the blind the node's decoder reads back and, only when it has one, the depositor key; a swap
     recorded with no blind asks with the address and min_sats alone
  W2 this device's words unreadable: a swap with a saved depositor index gets an error naming why (Codex REVIEW
     3483ef2a228e8d97), never an ask without its key; a swap with no index still asks
  S1 reserve_addresses registers Bitcoin and Monero at issuance (node/value.rs, read)
  S2 the mint step polls with deposit_status_ask(mint_blind, depositor_index)? and so surfaces its error (wallet lib.rs, read)
  S3 the status route arm calls no watcher's registrar directly (rpc_http.rs, read)
  G1 the wallet waits for its node's read: Bitcoin always, Monero never, ether/SOL/ZEC only when the node observes the address; an
     older node's answer (no observed) as before; an asset the table does not know waits
  G2 the status read answers observed exactly when the coin's watcher holds a reading (a 0 reading too); never read: false
  E1 a node that reads no ether, SOL or ZEC: the wallet's poll through the route sends the mint request at once for each; a node
     that reads them waits for its confirmed read, which then lets the request go
  (the request vault — which vault a request a node cannot judge is sealed to, kept through a vault count change and a restart — is
   tools/net/zec_request_route.py's, Codex REVIEW 875b77e0f4f47144)
  S5 the mint step gates with gates_on_local_read(&asset, &status), not asset != "XMR" (wallet lib.rs, read)

Self-contained: rustc 1.89 and the pinned serde_json archive below; nothing else is read but this tree (or git show <rev>).

    python3 -I -B tools/net/deposit_watch.py <rev|WORK> ['file:old=>>new|||file:old2=>>new2'], file one of rpc value assets wallet
"""
import hashlib
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANE = str(HERE.parents[1])  # this tree's root: `WORK` reads the files beside this script
NODE = 'monerousd-node-zkdag/src/'
FILES = {'rpc': NODE + 'rpc_http.rs', 'value': NODE + 'node/value.rs', 'assets': NODE + 'bridge_assets.rs',
         'wallet': 'monerousd-wallet-v2/src-tauri/src/lib.rs', 'base': NODE + 'rpc_http_base.rs', 'sf': NODE + 'spend_frontier.rs'}
PIN = Path.home() / '.cargo-targets/speed5-tests-cov/pin/deps'
ARCHIVES = {'serde_json': ('libserde_json-63dd260d21f32af9.rlib', 'fa82ebe2a07b72da')}
HEAD_ASK = '.send_json(serde_json::json!({ "address": reserve_address, "min_sats": min_sats }))'
WORK_ASK = '.send_json(deposit_status_ask(&reserve_address, min_sats, list[idx].mint_blind.as_ref(), list[idx].depositor_index)?)'
V1_ASK = 'fn deposit_status_ask(address: &str, min_sats: u64, mint_blind: Option<&Digest4>, depositor_x: Option<[u8; 32]>) -> serde_json::Value {'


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
    return grab(text, r'^(?:pub(?:\(crate\))? )?fn ' + re.escape(name) + r'\(.*?^}\n', name)


def method(text, name):
    return grab(text, r'^    (?:pub )?fn ' + re.escape(name) + r'\(.*?^    }\n', name)


def optional(f, *a):
    try:
        return f(*a)
    except ValueError:
        return ''


def route_arm(rpc):
    return grab(rpc, r'^        \("POST", "/btc_deposit_status"\) \| \("GET", "/btc_deposit_status"\) => \{.*?(?=^        \("POST", "/peg_in_confidential"\))',
                'the /btc_deposit_status arm')


PRELUDE = r'''
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

pub mod usdm_decider { pub mod poseidon2_compress { pub const DIGEST_LANES: usize = 8; pub type Digest = [u64; DIGEST_LANES]; pub fn zero_digest() -> Digest { [0; DIGEST_LANES] } } }
pub mod spend_frontier {
    use crate::usdm_decider;
    pub type Digest4 = usdm_decider::poseidon2_compress::Digest;
//SPEND_FRONTIER
}
pub mod usdmd_node { pub use crate::spend_frontier; pub use crate::bridge_assets; }
pub type Digest4 = spend_frontier::Digest4;
/// SIMULATED: hex
pub mod hex { pub fn encode(b: impl AsRef<[u8]>) -> String { b.as_ref().iter().map(|x| format!("{x:02x}")).collect() } }
//BASE
thread_local! { pub static WORDS: RefCell<bool> = RefCell::new(true); }
/// SIMULATED: the depositor key at a saved index, from this device's 24 words (unreadable: the real refusal's text)
pub fn depositor_key_at(index: u32) -> Result<([u8; 32], [u8; 32]), String> {
    if !WORDS.with(|w| *w.borrow()) { return Err("a Bitcoin deposit needs this device's persisted 24 words — restore once more to persist them".into()); }
    Ok(([1; 32], [0x44 ^ (index as u8); 32]))
}
pub fn err_json(e: &str) -> String { format!("{{\"status\":\"ERR\",\"error\":\"{e}\"}}") }

thread_local! {
    pub static WATCH: RefCell<BTreeMap<&'static str, BTreeSet<String>>> = RefCell::new(BTreeMap::new());
    pub static SEEN: RefCell<BTreeMap<String, (u64, u64)>> = RefCell::new(BTreeMap::new());
}
pub fn rows() -> usize { WATCH.with(|w| w.borrow().values().map(|s| s.len()).sum()) }
pub fn watched(kind: &'static str, a: &str) -> bool { WATCH.with(|w| w.borrow().get(kind).is_some_and(|s| s.contains(a))) }
pub fn restart() { WATCH.with(|w| w.borrow_mut().clear()); }

pub mod bridge_assets {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AddressKind { NativeRest, Monero, Ethereum, Solana, Zcash }
    pub struct BridgeCoin { pub ticker: &'static str, pub address_kind: AddressKind }
    static K: [BridgeCoin; 5] = [BridgeCoin { ticker: "BTC", address_kind: AddressKind::NativeRest }, BridgeCoin { ticker: "XMR", address_kind: AddressKind::Monero },
        BridgeCoin { ticker: "ETH", address_kind: AddressKind::Ethereum }, BridgeCoin { ticker: "SOL", address_kind: AddressKind::Solana },
        BridgeCoin { ticker: "ZEC", address_kind: AddressKind::Zcash }];
    /// SIMULATED: the table's kind of an address, by its prefix, and its ticker rows
    pub fn by_address(a: &str) -> &'static BridgeCoin { &K[crate::kind_index(a)] }
    pub fn by_ticker(t: &str) -> Option<&'static BridgeCoin> { K.iter().find(|c| c.ticker == t) }
    impl AddressKind {
//WATCH
    }
}
pub fn kind_index(a: &str) -> usize {
    if a.starts_with("0x") { 2 } else if a.starts_with("bcrt1") || a.starts_with("bc1") || a.starts_with("tb1") { 0 }
    else if a.starts_with('4') && a.len() >= 95 { 1 } else if a.starts_with("u1") { 4 } else { 3 }
}
/// SIMULATED: the five watchers — each takes only its own kind's address at its door, and reads a seeded (confirmed, pending)
macro_rules! watcher {
    ($m:ident, $name:literal, $idx:literal) => {
        pub mod $m {
            pub fn watch_issued_reserve(a: &str) -> bool {
                let a = a.trim();
                if a.is_empty() || crate::kind_index(a) != $idx { return false; }
                crate::WATCH.with(|w| w.borrow_mut().entry($name).or_default().insert(a.to_string()));
                true
            }
            pub fn reading(a: &str) -> Option<(u64, u64)> { crate::SEEN.with(|s| s.borrow().get(a).copied()) }
        }
    };
}
watcher!(btc_w, "btc", 0);
watcher!(xmr_w, "xmr", 1);
watcher!(eth_w, "eth", 2);
watcher!(sol_w, "sol", 3);
watcher!(zec_w, "zec", 4);
pub mod btc_watch {
    pub use crate::btc_w::watch_issued_reserve;
    pub fn confirmed_pending_cached(a: &str) -> (u64, u64) { crate::btc_w::reading(a).unwrap_or((0, 0)) }
    pub fn coins_cached(a: &str) -> Option<Vec<(u64, u64)>> { crate::btc_w::reading(a).map(|r| vec![r]) }
}
pub mod xmr_watch { pub use crate::xmr_w::watch_issued_reserve; pub fn confirmed_pending_cached(a: &str) -> Option<(u64, u64)> { crate::xmr_w::reading(a) } }
pub mod eth_watch { pub use crate::eth_w::watch_issued_reserve; pub fn confirmed_pending_cached(a: &str) -> Option<(u64, u64)> { crate::eth_w::reading(a) } }
pub mod sol_watch { pub use crate::sol_w::watch_issued_reserve; pub fn confirmed_pending_cached(a: &str) -> Option<(u64, u64)> { crate::sol_w::reading(a) } }
pub mod zec_watch { pub use crate::zec_w::watch_issued_reserve; pub fn confirmed_pending_cached(a: &str) -> Option<(u64, u64)> { crate::zec_w::reading(a) } }

/// SIMULATED: the derivations every address kind is cut by
fn mix(tag: &str, parts: &[&[u8]]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in tag.bytes().chain(parts.iter().flat_map(|p| p.iter().copied())) { h = (h ^ b as u64).wrapping_mul(0x100000001b3); }
    let mut s = String::new();
    for i in 0..8u64 { s.push_str(&format!("{:016x}", h.rotate_left((i * 7) as u32) ^ i.wrapping_mul(0x9e3779b97f4a7c15))); }
    s
}
pub mod eth_vault {
    pub fn deposit_tag(nonce: &[u8]) -> [u8; 32] { let h = crate::mix("tag", &[nonce]); std::array::from_fn(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()) }
    pub fn key_vault<M>(vault: u32, members: &M) -> Option<((), [u8; 20])> { Some(((), [0x5a; 20])) }
    pub fn deposit_address(v: &[u8; 20], tag: &[u8; 32]) -> [u8; 20] { let h = crate::mix("fwd", &[v, tag]); std::array::from_fn(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()) }
    pub fn address_text(a: &[u8; 20]) -> String { format!("0x{}", crate::hex::encode(a)) }
}
pub mod peg { pub const COIN_SOL_ASSET_ID: u32 = 0x534f; }
pub mod frost_sol {
    pub struct VerifyingKey(pub Vec<u8>);
    impl VerifyingKey { pub fn deserialize(b: &[u8]) -> Result<Self, ()> { Ok(VerifyingKey(b.to_vec())) } }
    pub fn deposit_account(g: &VerifyingKey, tag: &[u8; 32]) -> Option<[u8; 32]> { let h = crate::mix("sol", &[&g.0, tag]); Some(std::array::from_fn(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())) }
}
pub mod sol { pub fn address(a: &[u8; 32]) -> String { format!("So{}", &crate::hex::encode(a)[..42]) } }
pub fn sim_btc(nonce: &[u8], d: &[u8; 32]) -> String { format!("bcrt1p{}", &mix("btc", &[nonce, d])[..58]) }
pub fn sim_xmr(nonce: &[u8]) -> String { format!("4{}", &mix("xmr", &[nonce])[..105]) }
pub fn sim_zec(nonce: &[u8]) -> String { format!("u1{}", &mix("zec", &[nonce])[..80]) }
pub struct RowBtc { pub members: Vec<[u8; 32]> }
pub struct Row { pub btc: RowBtc, pub since_tick: u64 }
pub struct Peg;
impl Peg {
    pub fn vault_key_current(&self, vault: u32) -> Option<Row> { Some(Row { btc: RowBtc { members: vec![[7; 32]] }, since_tick: 5 }) }
    pub fn vault_coin_key(&self, vault: u32, since: u64, asset: u32) -> Option<Vec<u8>> { Some(vec![9; 32]) }
}
pub struct Node { pub peg: Peg }
thread_local! { pub static MEMBER: RefCell<bool> = RefCell::new(true); }
/// SIMULATED: whether this node holds the routed vault's ZEC view seed (a member) — only a member derives a Zcash deposit address
pub fn member() -> bool { MEMBER.with(|m| *m.borrow()) }
pub const ROUTED: u32 = 2;
pub fn sim_derive(kind: bridge_assets::AddressKind, d_blind: &Digest4, depositor_x: Option<&[u8; 32]>) -> Option<String> {
    use bridge_assets::AddressKind;
    let nonce = spend_frontier::digest_to_lane_bytes(d_blind);
    let tag = eth_vault::deposit_tag(&nonce);
    match kind {
        AddressKind::NativeRest => depositor_x.map(|d| sim_btc(&nonce, d)),
        AddressKind::Monero => Some(sim_xmr(&nonce)),
        AddressKind::Ethereum => Some(eth_vault::address_text(&eth_vault::deposit_address(&[0x5a; 20], &tag))),
        AddressKind::Solana => frost_sol::deposit_account(&frost_sol::VerifyingKey(vec![9; 32]), &tag).map(|a| sol::address(&a)),
        AddressKind::Zcash => member().then(|| sim_zec(&nonce)),
    }
}
impl Node {
    pub fn peg(&self) -> &Peg { &self.peg }
    pub fn deposit_vault_for_kind(&self, nonce: &[u8], kind: bridge_assets::AddressKind) -> u32 { ROUTED }
    /// SIMULATED: the real one derives both addresses and registers each (S1 reads that it does)
    pub fn reserve_addresses(&self, nonce: &[u8], depositor_x: Option<&[u8; 32]>) -> (Option<String>, Option<String>) {
        let btc = depositor_x.map(|d| sim_btc(nonce, d));
        let xmr = Some(sim_xmr(nonce));
        if let Some(a) = &btc { let _ = crate::btc_watch::watch_issued_reserve(a); }
        if let Some(a) = &xmr { let _ = crate::xmr_watch::watch_issued_reserve(a); }
        (btc, xmr)
    }
//ZEC_FOR
    /// SIMULATED: Some exactly when a vault's derivation under this blind (and depositor key) gives the address
    pub fn vault_of_reserve_address(&self, address: &str, d_blind: &Digest4, depositor_x: Option<&[u8; 32]>) -> Option<u32> {
        (sim_derive(bridge_assets::by_address(address).address_kind, d_blind, depositor_x).as_deref() == Some(address)).then_some(ROUTED)
    }
//NODE
}
pub struct Rt { pub node: Node }
impl Rt { pub fn node(&self) -> &Node { &self.node } }
pub fn route(rt: &std::sync::Mutex<Rt>, body: &str) -> (u16, String) {
    let (method, path) = ("POST", "/btc_deposit_status");
    match (method, path) {
//ROUTE
        _ => unreachable!(),
    }
}
//ASK
//GATE

struct T { fails: u32 }
impl T {
    fn check(&mut self, name: &str, ok: bool, what: String) {
        println!("{} {name}: {what}", if ok { "PASS" } else { "FAIL" });
        if !ok { self.fails += 1; }
    }
}

const KINDS: [(bridge_assets::AddressKind, &str); 5] = [(bridge_assets::AddressKind::NativeRest, "btc"), (bridge_assets::AddressKind::Monero, "xmr"),
    (bridge_assets::AddressKind::Ethereum, "eth"), (bridge_assets::AddressKind::Solana, "sol"), (bridge_assets::AddressKind::Zcash, "zec")];

fn main() {
    let mut t = T { fails: 0 };
    let rt = std::sync::Mutex::new(Rt { node: Node { peg: Peg } });
    let blind: Digest4 = [3, 1, 4, 1, 5, 9, 2, 6];
    let other_blind: Digest4 = [2, 7, 1, 8, 2, 8, 1, 8];
    let dx = depositor_key_at(0).unwrap().1;
    let min = 10_000u64;
    let poll = |a: &str, b: Option<&Digest4>, i: Option<u32>| route(&rt, &deposit_status_ask(a, min, b, i).expect("the words are readable").to_string());
    let lane = spend_frontier::digest_to_lane_bytes(&blind);

    // K0
    let back = spend_frontier::digest_from_lane_bytes(&lane);
    let hx = hex_decode(&hex::encode(lane));
    t.check("K0", back == Some(blind) && hx.as_deref() == Some(&lane[..]) && spend_frontier::digest_from_lane_bytes(&lane[..63]).is_none(),
        format!("lane bytes {} long, decode back {}, hex back {}, a short buffer refused", lane.len(), back == Some(blind), hx.as_deref() == Some(&lane[..])));

    // I1
    restart();
    let issued: Vec<(&str, String, bool)> = KINDS.iter().map(|(k, n)| {
        let got = rt.lock().unwrap().node().deposit_address_of(*k, &blind, (*n == "btc").then_some(&dx));
        let a = got.map(|(a, _)| a).unwrap_or_default();
        let w = watched(n, &a);
        (*n, a, w)
    }).collect();
    t.check("I1", issued.iter().all(|(_, a, w)| !a.is_empty() && *w),
        format!("issued and watched: {:?}", issued.iter().map(|(n, a, w)| format!("{n}={}", if a.is_empty() { "none" } else if *w { "watched" } else { "NOT watched" })).collect::<Vec<_>>()));

    // R1
    restart();
    let healed: Vec<(&str, bool)> = issued.iter().map(|(n, a, _)| {
        let _ = poll(a, Some(&blind), (*n == "btc").then_some(0));
        (*n, watched(n, a))
    }).collect();
    t.check("R1", healed.iter().all(|(_, w)| *w), format!("after a restart, one poll each: {healed:?}"));

    // R2
    restart();
    let mut posted = 0;
    for i in 0..5_000u32 { let _ = poll(&format!("0x{:040x}", 0xdead_0000_0000u64 + i as u64), None, None); posted += 1; }
    for i in 0..1_000u32 {
        for a in [format!("So{:042x}", i), format!("u1{:080x}", i), format!("bcrt1p{:058x}", i), format!("4{:0105x}", i)] { let _ = poll(&a, None, None); posted += 1; }
    }
    t.check("R2", rows() == 0, format!("{posted} well-formed addresses no vault derives, posted bare: {} watch rows", rows()));

    // R3
    restart();
    for (n, a, _) in &issued {
        let _ = poll(a, Some(&other_blind), (*n == "btc").then_some(0));
        let _ = route(&rt, &format!("{{\"address\":\"{a}\",\"min_sats\":{min},\"d_blind_hex\":\"zz{}\"}}", hex::encode(lane)));
        let _ = route(&rt, &format!("{{\"address\":\"{a}\",\"min_sats\":{min},\"d_blind_hex\":\"{}\"}}", &hex::encode(lane)[..126]));
    }
    let btc = &issued[0].1;
    let _ = poll(btc, Some(&blind), Some(1));
    let _ = poll(btc, Some(&blind), None);
    t.check("R3", rows() == 0, format!("each coin's address under another blind, a malformed and a short blind, Bitcoin's under another or no depositor key: {} watch rows", rows()));

    // R4
    restart();
    let seeds = [(min + 5, 3), (0, 0), (min - 1, 7), (min * 4, 0), (min, min)];
    for ((_, a, _), s) in issued.iter().zip(seeds) { SEEN.with(|m| m.borrow_mut().insert(a.clone(), s)); }
    let mut r4 = Vec::new();
    for ((n, a, _), s) in issued.iter().zip(seeds) {
        for b in [None, Some(&blind)] {
            let (code, body) = poll(a, b, (*n == "btc").then_some(0));
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let ok = code == 200 && v["confirmed_sats"].as_u64() == Some(s.0) && v["pending_sats"].as_u64() == Some(s.1)
                && v["confirmed"].as_bool() == Some(s.0 >= min) && v["reachable"].as_bool() == Some(true);
            r4.push((*n, b.is_some(), ok));
        }
    }
    restart();
    let (_, empty) = route(&rt, &format!("{{\"address\":\"\",\"min_sats\":{min},\"d_blind_hex\":\"{}\"}}", hex::encode(lane)));
    let ev: serde_json::Value = serde_json::from_str(&empty).unwrap_or_default();
    t.check("R4", r4.iter().all(|r| r.2) && ev["reachable"].as_bool() == Some(false) && ev["confirmed_sats"].as_u64() == Some(0) && rows() == 0,
        format!("{} of {} answers carry the watcher's reading; an empty address answers reachable={} with {} rows", r4.iter().filter(|r| r.2).count(), r4.len(), ev["reachable"], rows()));

    // W1
    let ask = deposit_status_ask("bcrt1pexample", 7, Some(&blind), Some(0)).unwrap_or_default();
    let read = ask["d_blind_hex"].as_str().and_then(hex_decode).and_then(|b| spend_frontier::digest_from_lane_bytes(&b));
    let bare = deposit_status_ask("0xexample", 7, None, None).unwrap_or_default();
    let eth = deposit_status_ask("0xexample", 7, Some(&blind), None).unwrap_or_default();
    let keys = |v: &serde_json::Value| v.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();
    t.check("W1", read == Some(blind) && ask["depositor_x_hex"].as_str() == Some(hex::encode(dx).as_str()) && ask["address"] == "bcrt1pexample"
        && ask["min_sats"] == 7 && keys(&bare) == ["address", "min_sats"] && eth.get("depositor_x_hex").is_none() && eth.get("d_blind_hex").is_some(),
        format!("blind read back {}, depositor key {}, keys with none {:?}, ether keys {:?}", read == Some(blind), ask["depositor_x_hex"].is_string(), keys(&bare), keys(&eth)));

    // W2
    WORDS.with(|w| *w.borrow_mut() = false);
    let lost = deposit_status_ask(&issued[0].1, min, Some(&blind), Some(0));
    let none = deposit_status_ask(&issued[2].1, min, Some(&blind), None);
    WORDS.with(|w| *w.borrow_mut() = true);
    t.check("W2", matches!(&lost, Err(e) if e.contains("could not be derived") && e.contains("24 words")) && none.as_ref().is_ok_and(|v| v.get("depositor_x_hex").is_none() && v.get("d_blind_hex").is_some()),
        format!("words unreadable: a saved index gives {:?}; no index gives an ask {}", lost.as_ref().map(|_| "an ask without its key").map_err(|e| &e[..e.len().min(70)]), none.is_ok()));

    // G1
    let ans = |o: Option<bool>| match o { Some(b) => serde_json::json!({ "status": "OK", "observed": b }), None => serde_json::json!({ "status": "OK" }) };
    let g1 = [("BTC", None, true), ("BTC", Some(false), true), ("BTC", Some(true), true), ("XMR", Some(true), false), ("XMR", Some(false), false),
        ("ETH", Some(false), false), ("SOL", Some(false), false), ("ZEC", Some(false), false), ("ETH", Some(true), true), ("SOL", Some(true), true),
        ("ZEC", Some(true), true), ("ETH", None, true), ("ZEC", None, true), ("DOGE", Some(false), true)];
    let g1w: Vec<String> = g1.iter().filter(|(a, o, want)| gates_on_local_read(a, &ans(*o)) != *want).map(|(a, o, w)| format!("{a} observed={o:?} want gate {w}")).collect();
    t.check("G1", g1w.is_empty(), format!("{} of {} cases gate as designed; wrong: {g1w:?}", g1.len() - g1w.len(), g1.len()));

    // G2
    restart();
    SEEN.with(|m| m.borrow_mut().clear());
    let obs = |a: &str| -> (Option<bool>, u64) { let v: serde_json::Value = serde_json::from_str(&poll(a, None, None).1).unwrap_or_default(); (v["observed"].as_bool(), v["confirmed_sats"].as_u64().unwrap_or(9)) };
    let unread: Vec<_> = issued.iter().map(|(n, a, _)| (*n, obs(a))).collect();
    for (_, a, _) in &issued { SEEN.with(|m| m.borrow_mut().insert(a.clone(), (0, 0))); }
    let read0: Vec<_> = issued.iter().map(|(n, a, _)| (*n, obs(a))).collect();
    t.check("G2", unread.iter().all(|(_, o)| *o == (Some(false), 0)) && read0.iter().all(|(_, o)| *o == (Some(true), 0)),
        format!("never read: {unread:?}; read as 0: {read0:?}"));

    // E1
    SEEN.with(|m| m.borrow_mut().clear());
    let step = |ticker: &str, a: &str| -> (bool, bool) {
        let v: serde_json::Value = serde_json::from_str(&poll(a, Some(&blind), (ticker == "BTC").then_some(0)).1).unwrap_or_default();
        let gate = gates_on_local_read(ticker, &v);
        (gate, !gate || v["confirmed"].as_bool() == Some(true)) // (waits on its read, the request goes now)
    };
    let tick = ["BTC", "XMR", "ETH", "SOL", "ZEC"];
    let outside: Vec<_> = tick.iter().zip(&issued).map(|(tk, (_, a, _))| (*tk, step(tk, a).1)).collect();
    for (_, a, _) in &issued { SEEN.with(|m| m.borrow_mut().insert(a.clone(), (0, 0))); }
    let reading: Vec<_> = tick.iter().zip(&issued).map(|(tk, (_, a, _))| (*tk, step(tk, a).1)).collect();
    for (_, a, _) in &issued { SEEN.with(|m| m.borrow_mut().insert(a.clone(), (min, 0))); }
    let matured: Vec<_> = tick.iter().zip(&issued).map(|(tk, (_, a, _))| (*tk, step(tk, a).1)).collect();
    let goes = |v: &Vec<(&str, bool)>, t: &str| v.iter().find(|(k, _)| *k == t).map(|(_, g)| *g) == Some(true);
    t.check("E1", ["XMR", "ETH", "SOL", "ZEC"].iter().all(|k| goes(&outside, k)) && !goes(&outside, "BTC")
        && ["XMR"].iter().all(|k| goes(&reading, k)) && ["BTC", "ETH", "SOL", "ZEC"].iter().all(|k| !goes(&reading, k))
        && tick.iter().all(|k| goes(&matured, k)),
        format!("request goes — node reads nothing: {outside:?}; node reads 0: {reading:?}; node reads it matured: {matured:?}"));

//S
    println!("{} failed", t.fails);
    std::process::exit(if t.fails == 0 { 0 } else { 1 });
}
'''


def reads(texts):
    value, wallet, rpc = texts['value'], texts['wallet'], texts['rpc']
    ra = optional(method, value, 'reserve_addresses')
    s1 = 'crate::btc_watch::watch_issued_reserve(a)' in ra and 'crate::xmr_watch::watch_issued_reserve(a)' in ra
    mint = optional(top_fn, wallet, 'wallet_try_mint_blocking')
    s2 = WORK_ASK in mint and HEAD_ASK not in mint
    v1 = 'list[idx].depositor_index.and_then(|i| depositor_key_at(i).ok()).map(|k| k.1)))' in mint
    arm = optional(route_arm, rpc)
    s3 = bool(arm) and 'watch_issued_reserve(' not in arm
    s5 = 'let gate_on_local_read = gates_on_local_read(&asset, &status);' in mint and 'let gate_on_local_read = asset != "XMR";' not in mint
    return s1, s2, s3, mint, v1, s5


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
        if a not in texts[f]:
            raise SystemExit(f'sabotage text not found in {f}: {a!r}')
        texts[f] = texts[f].replace(a, b)
    s1, s2, s3, mint, v1, s5 = reads(texts)
    gate = optional(top_fn, texts['wallet'], 'gates_on_local_read')
    if not gate:
        if 'let gate_on_local_read = asset != "XMR";' not in mint:
            raise SystemExit('the mint step gates by no rule this harness knows')
        gate = ('/// the gate this revision\'s mint step applies (S5 reads it)\n'
                'fn gates_on_local_read(asset: &str, status: &serde_json::Value) -> bool { asset != "XMR" }\n')
    ask = optional(top_fn, texts['wallet'], 'deposit_status_ask')
    if not ask:
        if HEAD_ASK not in mint:
            raise SystemExit('the mint step sends no ask this harness knows')
        ask = ('/// the ask this revision\'s mint step sends (S2 reads it): the address and min_sats alone\n'
               'fn deposit_status_ask(address: &str, min_sats: u64, mint_blind: Option<&Digest4>, depositor_index: Option<u32>) -> Result<serde_json::Value, String> {\n'
               '    Ok(serde_json::json!({ "address": address, "min_sats": min_sats }))\n}\n')
    elif V1_ASK in ask:
        # ff00ab503: the ask took the key, and its one call site collapsed a failed lookup to none (read by S2)
        ask = (ask.replace('fn deposit_status_ask(', 'fn deposit_status_ask_v1(', 1)
               + 'fn deposit_status_ask(address: &str, min_sats: u64, mint_blind: Option<&Digest4>, depositor_index: Option<u32>) -> Result<serde_json::Value, String> {\n'
               '    Ok(deposit_status_ask_v1(address, min_sats, mint_blind, depositor_index.and_then(|i| depositor_key_at(i).ok()).map(|k| k.1)))\n}\n')
    sf, base = texts['sf'], texts['base']
    node = method(texts['value'], 'deposit_address_of') + optional(method, texts['value'], 'derive_deposit_address')
    s = (f'    t.check("S1", {str(s1).lower()}, "reserve_addresses registers Bitcoin and Monero at issuance: {s1}".to_string());\n'
         f'    t.check("S2", {str(s2).lower()}, "the mint step polls with deposit_status_ask(mint_blind, depositor_index)? and surfaces its error: {s2}".to_string());\n'
         f'    t.check("S3", {str(s3).lower()}, "the status route arm calls no watcher\'s registrar directly: {s3}".to_string());\n'
         f'    t.check("S5", {str(s5).lower()}, "the mint step gates with gates_on_local_read(&asset, &status): {s5}".to_string());\n')
    parts = {
        '//SPEND_FRONTIER': grab(sf, r'^pub const DIGEST_LANE_BYTES\b[^\n]*\n', 'DIGEST_LANE_BYTES') + top_fn(sf, 'digest_to_lane_bytes') + top_fn(sf, 'digest_from_lane_bytes'),
        '//BASE': top_fn(base, 'json_str_field') + top_fn(base, 'json_num_field') + top_fn(base, 'hex_decode') + top_fn(base, 'hex_val'),
        '//WATCH': optional(method, texts['assets'], 'watch'),
        # the ZEC address of this revision's own shape: with the vault it was cut under (A-F353's answer to Codex), or alone
        '//ZEC_FOR': ('    pub fn zec_deposit_address_for(&self, d_blind: &Digest4) -> Option<(String, u32)> { member().then(|| (sim_zec(&spend_frontier::digest_to_lane_bytes(d_blind)), ROUTED)) }\n'
                      if '.map(|(a, v)| (a, Some(v)))' in node else
                      '    pub fn zec_deposit_address_for(&self, d_blind: &Digest4) -> Option<String> { member().then(|| sim_zec(&spend_frontier::digest_to_lane_bytes(d_blind))) }\n'),
        '//GATE': gate,
        '//NODE': node,
        '//ROUTE': route_arm(texts['rpc']),
        '//ASK': ask,
        '//S': s,
    }
    prog = PRELUDE
    for mark, body in parts.items():
        prog = prog.replace(mark, body)
    return prog


def run(rev, sabotage=''):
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
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t) * 1000)} ms (address derivations, the vault-of-address decider, by_address, the five watchers, reserve_addresses and vault membership SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
