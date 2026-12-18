#!/usr/bin/python3 -I -B
"""A-F353 (Codex REVIEW 875b77e0f4f47144): A ZEC PURCHASE REACHES THE VAULT THAT CUT ITS ADDRESS, isolated, custodians' answer to the
members' attestation.

Only a vault's members derive a Zcash deposit address (the vault's view seed). 7c844fc02 sealed a request this node could not judge to
the vault the blind routes to NOW, so a vault seated (or a twin's turn) between issuance and mint sent a paid purchase to members who
cannot derive its address: it stayed pending. The fix keeps the vault the address was cut under: the custodians name it beside the
address (`/zec_deposit_address`), the wallet keeps it where at least two agree (`chain_proxy::agreed_zec_address`,
`kept_deposit_address`, `SwapRec::deposit_vault`) and names it in every mint request (`deposit_vault`); the node seals a request it cannot
judge (`Node::judges_kind_in`) to that vault's members (`Node::request_vault`), and keeps that vault with its own request for the
re-seal (`PegRequestSlot::own_vault`).

Extracted byte for byte from the revision: node.rs `vault_of_reserve_address`, `custodian_eks_of_vault`, `custody_vault_members`;
node/value.rs `reserve_address_is_ours`, `reserve_address_is_vaults`, `zec_reserve_address_is_vaults_own`, `zec_deposit_address_for`,
`request_seal_set`, `request_vault`, `judges_kind_in`, `peg_request_own_secret`; rpc_http.rs the `/zec_deposit_address` arm and
`request_issued_vault`; rpc_http_base.rs's JSON readers; the wallet's `kept_deposit_address` (lib.rs) and `agreed_zec_address`
(chain_proxy.rs). A revision without one of them runs the rule its own code applies (each such stand-in says so).
SIMULATED: the chain's seated vaults and members, its key rows and coin keys, the view seeds a node holds, the Zcash and public
derivations, the transport to the custodians (each answers through its own extracted arm), and the routing of a blind
(nonce[0] mod the vault count, which is what a count change moves).

Claims:
  A1 the wallet's agreement: the address all of at least two answers give; the vault when at least two name it and none names another;
     a liar can move neither (naming another vault only takes the vault away); an older custodian (no vault) counts for the address
  A2 issuance: the members of the routed vault answer the address and their vault, any other node NOT_A_MEMBER; the wallet keeps both
     (kept_deposit_address); a node's ready answer keeps the vault it names, none when it names none
  C1 THE SAME PURCHASE COMPLETES after a vault is seated (the blind's routing moves) and the buyer's node restarted (no slot survives):
     from a node outside every vault, a member of the newly routed vault and a member of the vault that cut it, the request is sealed
     to the members of the vault that cut it, and every one of them attests on its own node (reserve_address_is_ours)
  C2 the re-seal keeps the route: the door keeps the vault with its own request; after a custodian joins that vault, the re-seal of a
     native and of a coin-ledger request goes to that vault's current members, not to the newly routed vault
  C3 refusals and limits: a node that judges the named vault refuses a ZEC address that vault does not derive; a request naming a vault
     the chain does not seat is refused; an address of a public kind no vault derives is refused whatever vault the request names; a
     named vault never overrides a derivation (an address of vault 1 named vault 0 goes to 1); a record that names none routes by the
     blind now (the documented fallback for records made before this)
     SAFE-FALLBACK: a request that names no vault is sealed to the vault the blind routes to now, whose members re-derive the address
     before they attest (reserve_address_is_ours), exactly as for a named vault; it costs only availability, never a check.
  S1 both request doors pass request_issued_vault(body) to request_vault and keep the sealed vault with their own request (rpc_http.rs,
     read)
  S2 the re-seal passes the slot's own_vault to request_seal_set (node/value.rs, read)
  S3 the wallet keeps deposit_vault (serde default) at both record sites and names it in the mint request (lib.rs, read)
  S4 chain_proxy::zec_deposit_address returns agreed_zec_address over the custodians' answers (chain_proxy.rs, read)

Run: /usr/bin/python3 -I -B tools/net/zec_request_route.py [WORK|<rev>] [sabotage]
     sabotage = file:old=>>new|||file:old=>>new, file in node, value, rpc, assets, base, sf, wallet, proxy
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
WALLET = 'monerousd-wallet-v2/src-tauri/src/'
FILES = {'node': NODE + 'node.rs', 'value': NODE + 'node/value.rs', 'rpc': NODE + 'rpc_http.rs', 'assets': NODE + 'bridge_assets.rs',
         'base': NODE + 'rpc_http_base.rs', 'sf': NODE + 'spend_frontier.rs', 'wallet': WALLET + 'lib.rs', 'proxy': WALLET + 'chain_proxy.rs'}
PIN = Path.home() / '.cargo-targets/speed5-tests-cov/pin/deps'
ARCHIVES = {'serde_json': ('libserde_json-63dd260d21f32af9.rlib', 'fa82ebe2a07b72da')}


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


def zec_arm(rpc):
    return grab(rpc, r'^        \("POST", "/zec_deposit_address"\) => \{.*?(?=^        \("POST", "/get_governance"\))', 'the /zec_deposit_address arm')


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
pub fn err_json(e: &str) -> String { format!("{{\"status\":\"ERR\",\"error\":\"{e}\"}}") }
pub fn mix(tag: &str, parts: &[&[u8]]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in tag.bytes().chain(parts.iter().flat_map(|p| p.iter().copied())) { h = (h ^ b as u64).wrapping_mul(0x100000001b3); }
    let mut s = String::new();
    for i in 0..8u64 { s.push_str(&format!("{:016x}", h.rotate_left((i * 7) as u32) ^ i.wrapping_mul(0x9e3779b97f4a7c15))); }
    s
}
pub mod bridge_assets {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AddressKind { NativeRest, Monero, Ethereum, Solana, Zcash }
    pub struct BridgeCoin { pub ticker: &'static str, pub address_kind: AddressKind }
    static K: [BridgeCoin; 5] = [BridgeCoin { ticker: "BTC", address_kind: AddressKind::NativeRest }, BridgeCoin { ticker: "XMR", address_kind: AddressKind::Monero },
        BridgeCoin { ticker: "ETH", address_kind: AddressKind::Ethereum }, BridgeCoin { ticker: "SOL", address_kind: AddressKind::Solana },
        BridgeCoin { ticker: "ZEC", address_kind: AddressKind::Zcash }];
    /// SIMULATED: the table's kind of an address, by its prefix, and its ticker rows
    pub fn by_address(a: &str) -> &'static BridgeCoin {
        let i = if a.starts_with("0x") { 2 } else if a.starts_with("bcrt1") { 0 } else if a.starts_with('4') && a.len() >= 95 { 1 } else if a.starts_with("u1") { 4 } else { 3 };
        &K[i]
    }
    pub fn by_ticker(t: &str) -> Option<&'static BridgeCoin> { K.iter().find(|c| c.ticker == t) }
    impl AddressKind {
//MEMBERS
    }
}
pub mod peg {
    pub const COIN_ZEC_ASSET_ID: u32 = 0x5a45;
    pub struct PegLedger;
    /// SIMULATED: a coin ledger's id
    impl PegLedger { pub fn is_coin_ledger(asset_id: u32) -> bool { asset_id >= 0x100 } }
    pub struct VaultKeyRow { pub since_tick: u64 }
}
pub mod peg_attest {
    pub const PEG_REQUEST_IN: u8 = 1;
    pub const PEG_REQUEST_WRAPPED: u8 = 2;
    #[derive(Clone, Debug)] pub struct SweepAuth { pub depositor_x: [u8; 32] }
    #[derive(Clone, Debug)] pub struct RequestSecret { pub address: String, pub d_blind: crate::Digest4, pub sweep: Option<SweepAuth> }
    #[derive(Clone, Debug, Default)] pub struct PegRequestSlot { pub own: bool, pub own_secret: Option<RequestSecret>, pub own_vault: Option<u32> }
}
thread_local! {
    /// SIMULATED: the vaults whose view seeds the node now acting holds
    pub static SEEDS: RefCell<BTreeSet<u32>> = RefCell::new(BTreeSet::new());
    /// SIMULATED: the chain's seated vaults, and members a vault has beyond its first three
    pub static COUNT: RefCell<u32> = RefCell::new(2);
    pub static JOINED: RefCell<BTreeMap<u32, usize>> = RefCell::new(BTreeMap::new());
}
pub fn count() -> u32 { COUNT.with(|c| *c.borrow()) }
pub fn members_of(v: u32) -> Vec<[u8; 32]> {
    let n = JOINED.with(|j| j.borrow().get(&v).copied()).unwrap_or(3);
    (0..n).map(|i| { let mut id = [0u8; 32]; id[0] = v as u8; id[1] = i as u8 + 1; id }).collect()
}
pub mod frost_lane { pub fn view_seed(vault: u32, since_tick: u64, coin: u32) -> Option<[u8; 32]> { crate::SEEDS.with(|s| s.borrow().contains(&vault)).then_some([0x5e; 32]) } }
pub mod zec_watch {
    pub fn key_of(address: &str) -> Option<String> { address.trim().starts_with("u1").then(|| address.trim().to_string()) }
    /// SIMULATED: the diversified Orchard address of a vault's key under a tag
    pub fn vault_address(ak: &[u8; 32], seed: &[u8; 32], since_tick: u64, tag: &[u8; 32]) -> Option<String> { Some(format!("u1{}", &crate::mix("zec", &[ak, seed, tag])[..80])) }
}
pub mod eth_vault { pub fn deposit_tag(nonce: &[u8]) -> [u8; 32] { let h = crate::mix("tag", &[nonce]); std::array::from_fn(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()) } }
pub mod custody_vaults { pub fn twin_index(v: u32) -> Option<u32> { None } }
/// SIMULATED: a public kind's address of vault `v` under the blind — every node derives these
pub fn sim_pub(kind: bridge_assets::AddressKind, b: &Digest4, v: u32, d: Option<&[u8; 32]>) -> String {
    use bridge_assets::AddressKind;
    let n = spend_frontier::digest_to_lane_bytes(b);
    let vb = [v as u8];
    match kind {
        AddressKind::NativeRest => format!("bcrt1p{}", &mix("btc", &[&n, &vb, d.map(|x| &x[..]).unwrap_or(&[])])[..58]),
        AddressKind::Monero => format!("4{}", &mix("xmr", &[&n, &vb])[..105]),
        AddressKind::Ethereum => format!("0x{}", &mix("eth", &[&n, &vb])[..40]),
        AddressKind::Solana => format!("So{}", &mix("sol", &[&n, &vb])[..42]),
        AddressKind::Zcash => String::new(),
    }
}
pub struct Validators;
impl Validators {
    pub fn custody_vaults(&self) -> Vec<Vec<[u8; 32]>> { (0..count()).map(members_of).collect() }
    pub fn custody_twin_live(&self, t: u32) -> bool { false }
    pub fn custody_vault_at(&self, v: u32) -> Option<Vec<[u8; 32]>> { (v < count()).then(|| members_of(v)) }
    pub fn custodian_eks_of(&self, m: &[[u8; 32]]) -> Vec<([u8; 32], Vec<u8>)> { m.iter().map(|id| (*id, vec![id[0], id[1]])).collect() }
    pub fn bonded_custodian_eks(&self) -> Vec<([u8; 32], Vec<u8>)> { (0..count()).flat_map(|v| self.custodian_eks_of(&members_of(v))).collect() }
}
pub struct Peg;
static ROW: peg::VaultKeyRow = peg::VaultKeyRow { since_tick: 5 };
impl Peg {
    pub fn vault_key_current(&self, v: u32) -> Option<&peg::VaultKeyRow> { (v < count()).then_some(&ROW) }
    pub fn vault_coin_key(&self, v: u32, since: u64, coin: u32) -> Option<[u8; 32]> { (v < count()).then(|| [0xa0 ^ v as u8; 32]) }
    pub fn vault_ledgers_moved(&self, v: u32) -> bool { false }
}
pub struct Node { pub here: Option<u32>, pub seeds: BTreeSet<u32>, pub validators: Validators, pub peg: Peg, pub peg_requests: BTreeMap<[u8; 32], peg_attest::PegRequestSlot> }
pub fn node(here: Option<u32>, seeds: &[u32]) -> Node {
    Node { here, seeds: seeds.iter().copied().collect(), validators: Validators, peg: Peg, peg_requests: BTreeMap::new() }
}
/// run `f` as node `n`: `frost_lane::view_seed` reads the seeds it holds
pub fn acting<R>(n: &Node, f: impl FnOnce(&Node) -> R) -> R { SEEDS.with(|s| *s.borrow_mut() = n.seeds.clone()); f(n) }
impl Node {
    pub fn peg(&self) -> &Peg { &self.peg }
    pub fn vault_here(&self) -> u32 { self.here.unwrap_or(0) }
    /// SIMULATED: the routing of a blind over the seated vaults (what a vault seated between issuance and mint moves)
    pub fn deposit_vault_for_kind(&self, nonce: &[u8], kind: bridge_assets::AddressKind) -> u32 { u32::from(nonce[0]) % count() }
    pub fn vault_keys_mintable(&self, v: u32) -> Option<Vec<&peg::VaultKeyRow>> { (v < count()).then(|| vec![&ROW]) }
    pub fn xmr_reserve_address_is_vaults_own(&self, v: u32, a: &str, b: &Digest4) -> bool { sim_pub(bridge_assets::AddressKind::Monero, b, v, None) == a }
    pub fn eth_reserve_address_is_vaults_own(&self, v: u32, a: &str, b: &Digest4) -> bool { sim_pub(bridge_assets::AddressKind::Ethereum, b, v, None) == a }
    pub fn sol_reserve_address_is_vaults_own(&self, v: u32, a: &str, b: &Digest4) -> bool { sim_pub(bridge_assets::AddressKind::Solana, b, v, None) == a }
    pub fn deposit_leaf_in(&self, v: u32, a: &str, b: &Digest4, d: &[u8; 32]) -> Option<()> { (sim_pub(bridge_assets::AddressKind::NativeRest, b, v, Some(d)) == a).then_some(()) }
    pub fn xmr_reserve_address_is_ours(&self, a: &str, b: &Digest4) -> bool { self.xmr_reserve_address_is_vaults_own(self.vault_here(), a, b) }
    pub fn deposit_leaf_for(&self, a: &str, b: &Digest4, d: &[u8; 32]) -> Option<()> { self.deposit_leaf_in(self.vault_here(), a, b, d) }
//NODE
}
pub struct Rt { pub node: Node }
impl Rt { pub fn node(&self) -> &Node { &self.node } }
pub fn zec_route(rt: &std::sync::Mutex<Rt>, body: &str) -> (u16, String) {
    let (method, path) = ("POST", "/zec_deposit_address");
    match (method, path) {
//ROUTE
        _ => (404, String::new()),
    }
}
/// one custodian answering on its own node
pub fn ask_custodian(n: Node, body: &str) -> (u16, String) { SEEDS.with(|s| *s.borrow_mut() = n.seeds.clone()); zec_route(&std::sync::Mutex::new(Rt { node: n }), body) }
//ISSUED
pub mod chain_proxy {
    use std::cell::RefCell;
    pub const AGREE: usize = 2;
    thread_local! { pub static REACHED: RefCell<Vec<(Option<u32>, Vec<u32>)>> = RefCell::new(Vec::new()); }
//AGREED
    /// SIMULATED transport: each custodian the wallet reaches answers through its own extracted arm (the real one asks over Tor)
    pub fn zec_deposit_address(d_blind_hex: &str) -> Result<//ZEC_RET, String> {
        let body = serde_json::json!({ "d_blind_hex": d_blind_hex }).to_string();
        let answers: Vec<serde_json::Value> = REACHED.with(|r| r.borrow().clone()).into_iter()
            .filter_map(|(here, seeds)| serde_json::from_str(&crate::ask_custodian(crate::node(here, &seeds), &body).1).ok()).collect();
        agreed_zec_address(&answers)//ZEC_ADAPT
    }
}
/// SIMULATED: the wallet's own ether derivation (not reached by a ZEC buy)
fn eth_bridge_deposit_address(b: &Digest4) -> Result<(String, (), ()), String> { Ok((sim_pub(bridge_assets::AddressKind::Ethereum, b, 0, None), (), ())) }
//KEPT
//SHIMS
struct T { fails: u32 }
impl T { fn check(&mut self, id: &str, ok: bool, msg: String) { println!("{} {id}: {msg}", if ok { "PASS" } else { "FAIL" }); if !ok { self.fails += 1; } } }
fn set_count(n: u32) { COUNT.with(|c| *c.borrow_mut() = n); }

fn main() {
    use bridge_assets::AddressKind;
    let mut t = T { fails: 0 };
    // a blind that routes to vault 0 among two vaults and to vault 1 among three
    let blind: Digest4 = (1u64..).map(|i| { let mut d = [0u64; 8]; d[0] = i; d[1] = 77; d })
        .find(|d| { let n = spend_frontier::digest_to_lane_bytes(d); n[0] % 2 == 0 && n[0] % 3 == 1 }).unwrap();
    let other: Digest4 = { let mut d = blind; d[2] = 5; d };
    let nonce_hex = hex::encode(spend_frontier::digest_to_lane_bytes(&blind));

    // A1
    let ans = |a: &str, v: Option<u32>| match v {
        Some(v) => serde_json::json!({ "status": "OK", "address": a, "vault": v }),
        None => serde_json::json!({ "status": "OK", "address": a }),
    };
    let nm = serde_json::json!({ "status": "ERR", "error": "NOT_A_MEMBER" });
    let a1: Vec<(&str, Vec<serde_json::Value>, Option<(&str, Option<u32>)>)> = vec![
        ("three name vault 0", vec![ans("u1a", Some(0)), ans("u1a", Some(0)), ans("u1a", Some(0))], Some(("u1a", Some(0)))),
        ("a liar names vault 2", vec![ans("u1a", Some(0)), ans("u1a", Some(0)), ans("u1a", Some(2))], Some(("u1a", None))),
        ("an older custodian names none", vec![ans("u1a", Some(0)), ans("u1a", Some(0)), ans("u1a", None)], Some(("u1a", Some(0)))),
        ("only one names a vault", vec![ans("u1a", None), ans("u1a", None), ans("u1a", Some(0))], Some(("u1a", None))),
        ("the addresses differ", vec![ans("u1a", Some(0)), ans("u1b", Some(0)), ans("u1a", Some(0))], None),
        ("one answer", vec![ans("u1a", Some(0))], None),
        ("a non-member beside two", vec![ans("u1a", Some(1)), nm.clone(), ans("u1a", Some(1))], Some(("u1a", Some(1)))),
        ("a vault that is no number", vec![ans("u1a", Some(1)), ans("u1a", Some(1)), serde_json::json!({ "status": "OK", "address": "u1a", "vault": "x" })], Some(("u1a", Some(1)))),
    ];
    let a1w: Vec<String> = a1.iter().filter_map(|(name, answers, want)| {
        let got = chain_proxy::agreed_zec_address(answers).ok();
        let want = want.map(|(a, v)| (a.to_string(), v));
        (got != want).then(|| format!("{name}: {got:?} want {want:?}"))
    }).collect();
    t.check("A1", a1w.is_empty(), format!("{} of {} answer sets agree as designed; wrong: {a1w:?}", a1.len() - a1w.len(), a1.len()));

    // A2
    set_count(2);
    let r0 = node(None, &[]).deposit_vault_for_kind(&spend_frontier::digest_to_lane_bytes(&blind), AddressKind::Zcash);
    let body_of = |b: &Digest4| serde_json::json!({ "d_blind_hex": hex::encode(spend_frontier::digest_to_lane_bytes(b)) }).to_string();
    let member_answer: serde_json::Value = serde_json::from_str(&ask_custodian(node(Some(r0), &[r0]), &body_of(&blind)).1).unwrap_or_default();
    let outsider_answer: serde_json::Value = serde_json::from_str(&ask_custodian(node(Some(1), &[1]), &body_of(&blind)).1).unwrap_or_default();
    let addr = member_answer["address"].as_str().unwrap_or("").to_string();
    // vault {r0}'s address under another blind: one its members do not derive for this purchase's blind
    let foreign = serde_json::from_str::<serde_json::Value>(&ask_custodian(node(Some(r0), &[r0]), &body_of(&other)).1).unwrap_or_default()["address"].as_str().unwrap_or("").to_string();
    chain_proxy::REACHED.with(|r| *r.borrow_mut() = vec![(Some(r0), vec![r0]), (Some(r0), vec![r0]), (Some(r0), vec![r0]), (Some(1), vec![1])]);
    let asked = serde_json::json!({ "status": "OK", "reserve_ready": false, "asset": "ZEC", "reason": "ask_custodians" });
    let kept_zec = kept("ZEC", &asked, &blind, true);
    let btc = sim_pub(AddressKind::NativeRest, &blind, 1, Some(&[3; 32]));
    let ready_named = kept("BTC", &serde_json::json!({ "reserve_ready": true, "deposit_address": btc, "vault": 1 }), &blind, true);
    let ready_bare = kept("BTC", &serde_json::json!({ "reserve_ready": true, "deposit_address": btc }), &blind, true);
    t.check("A2", addr.starts_with("u1") && member_answer["vault"].as_u64() == Some(u64::from(r0)) && outsider_answer["error"].as_str() == Some("NOT_A_MEMBER")
        && kept_zec == Ok(Some((addr.clone(), Some(r0)))) && ready_named == Ok(Some((btc.clone(), Some(1)))) && ready_bare == Ok(Some((btc.clone(), None))),
        format!("member of vault {r0} answers {member_answer}; another vault's node {outsider_answer}; the wallet keeps {kept_zec:?}; a ready answer naming vault 1 {ready_named:?}, naming none {ready_bare:?}"));

    // C1
    let kept_vault = kept_zec.clone().ok().flatten().and_then(|(_, v)| v);
    set_count(3); // a vault is seated between issuance and mint: the blind now routes elsewhere
    let r1 = node(None, &[]).deposit_vault_for_kind(&spend_frontier::digest_to_lane_bytes(&blind), AddressKind::Zcash);
    let poll = |v: Option<u32>| serde_json::json!({ "reserve_address": addr, "d_blind_hex": nonce_hex, "deposit_vault": v }).to_string();
    let buyers: Vec<(&str, Node)> = vec![("outside every vault", node(None, &[])), ("a member of the newly routed vault", node(Some(r1), &[r1])),
        ("a member of the vault that cut it", node(Some(r0), &[r0]))];
    let mut c1 = Vec::new();
    for (name, n) in &buyers {
        let v = acting(n, |n| door_vault(n, &addr, &blind, &poll(kept_vault)));
        let sealed: Vec<[u8; 32]> = v.map(|v| n.custodian_eks_of_vault(v).into_iter().map(|(id, _)| id).collect()).unwrap_or_default();
        let attest = sealed.iter().filter(|id| { let m = node(Some(u32::from(id[0])), &[u32::from(id[0])]); acting(&m, |m| m.reserve_address_is_ours(&addr, &blind, None)) }).count();
        c1.push((*name, v, sealed.len(), attest, !sealed.is_empty() && attest == sealed.len()));
    }
    let r1_attest = members_of(r1).iter().filter(|id| { let m = node(Some(r1), &[r1]); acting(&m, |m| m.reserve_address_is_ours(&addr, &blind, None)) }).count();
    t.check("C1", r1 != r0 && c1.iter().all(|(_, v, _, _, done)| *v == Some(r0) && *done),
        format!("cut under vault {r0}, now routed to {r1}, request names {kept_vault:?}: (buyer's node, sealed to, custodians, attesting, completes) {c1:?}; the newly routed vault's members would attest {r1_attest} of 3"));

    // C2
    let key = [9u8; 32];
    let mut c2 = Vec::new();
    for (kind, asset) in [(peg_attest::PEG_REQUEST_IN, 0u32), (peg_attest::PEG_REQUEST_WRAPPED, 0x5a45)] {
        JOINED.with(|j| j.borrow_mut().clear());
        let mut n = node(None, &[]);
        n.peg_requests.insert(key, peg_attest::PegRequestSlot { own: true, ..Default::default() });
        let v = acting(&n, |n| door_vault(n, &addr, &blind, &poll(kept_vault)));
        keep_secret(&mut n, &key, peg_attest::RequestSecret { address: addr.clone(), d_blind: blind, sweep: None }, v);
        JOINED.with(|j| j.borrow_mut().insert(r0, 4)); // a custodian joins the vault that cut it
        let slot = n.peg_requests[&key].clone();
        let set: Vec<[u8; 32]> = slot.own_secret.as_ref().map(|s| acting(&n, |n| seal_set(n, kind, asset, s, slot.own_vault)).into_iter().map(|(id, _)| id).collect()).unwrap_or_default();
        c2.push((kind, slot.own_vault, set.len(), set == members_of(r0)));
    }
    JOINED.with(|j| j.borrow_mut().clear());
    t.check("C2", c2.iter().all(|(_, kept, _, ok)| *kept == Some(r0) && *ok),
        format!("(request kind, vault kept with it, re-sealed to, = vault {r0}'s 4 current members) {c2:?}"));

    // C3
    let member_foreign = acting(&node(Some(r0), &[r0]), |n| door_vault(n, &foreign, &blind, &poll(Some(r0))));
    let unseated = acting(&node(None, &[]), |n| door_vault(n, &addr, &blind, &poll(Some(9))));
    let publics: Vec<Option<u32>> = [AddressKind::Monero, AddressKind::Ethereum, AddressKind::Solana].iter()
        .map(|k| acting(&node(None, &[]), |n| door_vault(n, &sim_pub(*k, &other, 0, None), &blind, &poll(Some(r0))))).collect();
    let derived: Vec<Option<u32>> = [AddressKind::Monero, AddressKind::Ethereum, AddressKind::Solana].iter()
        .map(|k| acting(&node(None, &[]), |n| door_vault(n, &sim_pub(*k, &blind, 1, None), &blind, &poll(Some(0))))).collect();
    let unnamed = acting(&node(None, &[]), |n| door_vault(n, &addr, &blind, &poll(None)));
    t.check("C3", !foreign.is_empty() && member_foreign.is_none() && unseated.is_none() && publics.iter().all(|v| v.is_none())
        && derived.iter().all(|v| *v == Some(1)) && unnamed == Some(r1),
        format!("a member of vault {r0}, a ZEC address it does not derive: {member_foreign:?}; naming unseated vault 9: {unseated:?}; public addresses no vault derives: {publics:?}; addresses of vault 1 named vault 0: {derived:?}; a record naming none: {unnamed:?} (routed now: {r1})"));
//S
    println!("{} failed", t.fails);
    std::process::exit(if t.fails == 0 { 0 } else { 1 });
}
'''

NEW_SHIMS = '''/// the door's two lines, as both request doors run them (S1 reads them)
fn door_vault(n: &Node, addr: &str, blind: &Digest4, body: &str) -> Option<u32> { n.request_vault(addr, blind, None, request_issued_vault(body)) }
fn seal_set(n: &Node, kind: u8, asset: u32, s: &peg_attest::RequestSecret, kept: Option<u32>) -> Vec<([u8; 32], Vec<u8>)> { n.request_seal_set(kind, asset, s, kept) }
fn keep_secret(n: &mut Node, key: &[u8; 32], s: peg_attest::RequestSecret, v: Option<u32>) { n.peg_request_own_secret(key, s, v) }
'''
ROUTED_SHIMS = '''/// this revision's doors: request_vault takes no issued vault, the slot keeps none
fn door_vault(n: &Node, addr: &str, blind: &Digest4, body: &str) -> Option<u32> { n.request_vault(addr, blind, None) }
fn seal_set(n: &Node, kind: u8, asset: u32, s: &peg_attest::RequestSecret, kept: Option<u32>) -> Vec<([u8; 32], Vec<u8>)> { n.request_seal_set(kind, asset, s) }
fn keep_secret(n: &mut Node, key: &[u8; 32], s: peg_attest::RequestSecret, v: Option<u32>) { n.peg_request_own_secret(key, s) }
'''
OLD_SHIMS = '''/// this revision's doors: the vault this node re-derives the address under, nothing else
fn door_vault(n: &Node, addr: &str, blind: &Digest4, body: &str) -> Option<u32> { n.vault_of_reserve_address(addr, blind, None) }
fn seal_set(n: &Node, kind: u8, asset: u32, s: &peg_attest::RequestSecret, kept: Option<u32>) -> Vec<([u8; 32], Vec<u8>)> { n.request_seal_set(kind, asset, s) }
fn keep_secret(n: &mut Node, key: &[u8; 32], s: peg_attest::RequestSecret, v: Option<u32>) { n.peg_request_own_secret(key, s) }
'''
ROUTED_DERIVE = '''    /// SIMULATED: this revision's derive_deposit_address, its Zcash arm as written (the only kind its request_vault asks it of)
    pub fn derive_deposit_address(&self, kind: bridge_assets::AddressKind, d_blind: &Digest4, depositor_x: Option<&[u8; 32]>) -> Result<(String, Option<u32>), &'static str> {
        match kind {
            bridge_assets::AddressKind::Zcash => self.zec_deposit_address_for(d_blind).map(|a| (a, None)).ok_or("ask_custodians"),
            _ => Ok((String::new(), None)),
        }
    }
'''
OLD_AGREED = '''    /// this revision's rule (its zec_deposit_address): the address at least AGREE identical answers give, and no vault
    pub fn agreed_zec_address(answers: &[serde_json::Value]) -> Result<(String, Option<u32>), String> {
        let a: Vec<String> = answers.iter().filter(|v| v["status"].as_str() == Some("OK")).filter_map(|v| v["address"].as_str().map(str::to_string)).collect();
        let first = a.first().cloned().ok_or("no custodian answered")?;
        if a.len() >= AGREE && a.iter().all(|x| *x == first) { Ok((first, None)) } else { Err("fewer agree".into()) }
    }
'''


def reads(texts):
    rpc, value, wallet, proxy = texts['rpc'], texts['value'], texts['wallet'], texts['proxy']
    s1 = (rpc.count('request_issued_vault(body)') == 2 and rpc.count('rt.node().request_vault(&reserve_address') == 2
          and 'vault_of_reserve_address(&reserve_address' not in rpc
          and 'peg_request_own_secret(&req.slot_key(), secret.clone(), Some(deposit_vault));' in rpc
          and 'peg_request_own_secret(&req.slot_key(), secret.clone(), deposit_vault);' in rpc)
    s2 = 'self.request_seal_set(held.kind, held.asset_id, secret, s.own_vault)' in value
    mint = optional(top_fn, wallet, 'wallet_try_mint_blocking')
    buy = optional(top_fn, wallet, 'buy_swap_coin')
    status = optional(top_fn, wallet, 'wallet_swap_status_blocking')
    s3 = ('#[serde(default)]\n    deposit_vault: Option<u32>,' in wallet and '"deposit_vault": list[idx].deposit_vault,' in mint
          and 's.deposit_vault = deposit_vault;' in buy and '                deposit_vault,\n            });' in buy and 'rec.deposit_vault = vault;' in status)
    zda = optional(top_fn, proxy, 'zec_deposit_address')
    s4 = 'agreed_zec_address(&answers)' in zda
    return s1, s2, s3, s4


def build(rev, sabotage=''):
    texts = {k: src(rev, p) for k, p in FILES.items()}
    for item in filter(None, sabotage.split('|||')):
        f, pair = item.split(':', 1)
        a, b = pair.split('=>>')
        a, b = a.replace('\\n', '\n'), b.replace('\\n', '\n')
        if a not in texts[f]:
            raise SystemExit(f'sabotage text not found in {f}: {a!r}')
        texts[f] = texts[f].replace(a, b)
    value, node_rs, rpc, wallet, proxy = texts['value'], texts['node'], texts['rpc'], texts['wallet'], texts['proxy']
    judges = optional(method, value, 'judges_kind_in')
    members_only = optional(method, texts['assets'], 'derived_by_members_only')
    rvault = optional(method, value, 'request_vault')
    if judges:
        shims, derive = NEW_SHIMS, ''
    elif rvault:
        shims, derive = ROUTED_SHIMS, ROUTED_DERIVE
    else:
        shims, derive = OLD_SHIMS, ''
    nodefns = ''.join(method(node_rs, n) for n in ('vault_of_reserve_address', 'custodian_eks_of_vault', 'custody_vault_members'))
    nodefns += ''.join(method(value, n) for n in ('reserve_address_is_ours', 'reserve_address_is_vaults', 'zec_reserve_address_is_vaults_own',
                                                  'zec_deposit_address_for', 'request_seal_set', 'peg_request_own_secret'))
    nodefns += rvault + judges + derive
    kept_fn = top_fn(wallet, 'kept_deposit_address')
    new_kept = 'Result<Option<(String, Option<u32>)>, String>' in kept_fn
    agreed = optional(top_fn, proxy, 'agreed_zec_address')
    agreed = '\n'.join('    ' + l if l else l for l in agreed.splitlines()) + '\n' if agreed else OLD_AGREED
    kept_shim = ('fn kept(asset: &str, reserve: &serde_json::Value, b: &Digest4, ask: bool) -> Result<Option<(String, Option<u32>)>, String> { '
                 + ('kept_deposit_address(asset, reserve, b, ask) }\n' if new_kept else 'kept_deposit_address(asset, reserve, b, ask).map(|o| o.map(|a| (a, None))) }\n'))
    s1, s2, s3, s4 = reads(texts)
    s = ''.join(f'    t.check("{k}", {str(v).lower()}, "{what}: {v}".to_string());\n' for k, v, what in (
        ('S1', s1, 'both doors pass request_issued_vault(body) and keep the sealed vault with their own request'),
        ('S2', s2, 'the re-seal passes the slot\'s own_vault'),
        ('S3', s3, 'the wallet keeps deposit_vault at both record sites and names it in the mint request'),
        ('S4', s4, 'chain_proxy::zec_deposit_address returns agreed_zec_address over the answers')))
    sf, base = texts['sf'], texts['base']
    parts = {
        '//SPEND_FRONTIER': grab(sf, r'^pub const DIGEST_LANE_BYTES\b[^\n]*\n', 'DIGEST_LANE_BYTES') + top_fn(sf, 'digest_to_lane_bytes') + top_fn(sf, 'digest_from_lane_bytes'),
        '//BASE': top_fn(base, 'json_str_field') + top_fn(base, 'json_num_field') + top_fn(base, 'hex_decode') + top_fn(base, 'hex_val'),
        '//MEMBERS': members_only,
        '//NODE': nodefns,
        '//ROUTE': zec_arm(rpc),
        '//ISSUED': optional(top_fn, rpc, 'request_issued_vault'),
        '//AGREED': agreed,
        '//ZEC_RET': '(String, Option<u32>)' if new_kept else 'String',
        '//ZEC_ADAPT': '' if new_kept else '.map(|(a, _)| a)',
        '//KEPT': kept_fn + kept_shim,
        '//SHIMS': shims,
        '//S': s,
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
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t) * 1000)} ms (seated vaults, key rows, view seeds, derivations, '
          f'routing and the custodians\' transport SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
