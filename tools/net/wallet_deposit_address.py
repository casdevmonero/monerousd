#!/usr/bin/env python3
# Copyright (c) 2026, The MoneroUSD Protocol
# SPDX-License-Identifier: Apache-2.0
"""A-F350 (wallet): THE ONE DEPOSIT ADDRESS A SWAP RECORD KEEPS, isolated.

Custodians attest an ether deposit only under the forwarder's EIP-55 text (node/value.rs `eth_reserve_address_is_vaults_own`, A-F350),
because the deposit id hashes the text. The wallet decides the address a swap record keeps in ONE place,
`kept_deposit_address`, and both record sites call it: a new swap (`buy_swap_coin`, which may ask the ZEC custodians) and a swap
waiting for its reserve (`wallet_swap_status_blocking`, a status read that must not wait on custodians). Before, a new swap checked a
served ether address case-insensitively and then kept the SERVED text, and a waiting swap kept whatever ether address the node
served, unchecked.

Extracted byte for byte from the revision: `kept_deposit_address` (wallet lib.rs); `address_text`, `hex_lower`, `parse_address`
(eth_vault.rs, for the forwarder's spellings); `digest_to_lane_bytes` and `DIGEST_LANE_BYTES` (spend_frontier.rs). Keccak-256 is a
plain implementation checked against a published value (K0). SIMULATED: the coin table's ticker-to-kind rows (S0 reads them from
bridge_assets.rs), the wallet's own derivation of the forwarder (`eth_bridge_deposit_address`, which asks the node for the key row),
the ZEC custodians' answer (`chain_proxy::zec_deposit_address`), and `hex::encode`.

  K0 Keccak-256 of the empty string is the published value
  W1 ether, ready, served as the forwarder's EIP-55 text: kept as that text
  W2 ether, ready, served all-lower or all-upper: kept as the forwarder's EIP-55 text (the one spelling custodians attest)
  W3 ether, ready, served another forwarder: refused
  W4 not ready (no bonded quorum): nothing kept for any coin, nothing derived, no custodian asked
  W5 ZEC whose node says ask_custodians: a new swap takes the custodians' address; a status read keeps nothing and asks no one
  W6 BTC, XMR, SOL and ZEC, ready: the served text is kept byte for byte, nothing derived
  W7 a ready answer naming no address (absent, empty, blank) keeps nothing for any coin, derives nothing (Codex REVIEW
     301edb55c5ad1593); a custodians' blank answer neither; a served text with spaces around it is kept trimmed
  W9 reviewed Buy refuses blank ready addresses before saving. Forming reserves wait. Route validation is simulated.
  S0 the coin table maps BTC, XMR, ETH, SOL and ZEC to the kinds simulated here (bridge_assets.rs, read)
  S1 buy_swap_coin takes its address from the decider, asking custodians, is ready only on an address, and keeps no ether
     check of its own (lib.rs, read)
  S2 wallet_swap_status_blocking takes its address from the decider without asking, and no record site copies a served
     deposit_address directly (lib.rs, read)

Self-contained: rustc 1.89 and the pinned serde_json archive below; nothing else is read but this tree (or git show <rev>).

    python3 -I -B tools/net/wallet_deposit_address.py <rev|WORK> ['old=>>new|||old2=>>new2' sabotage on the wallet's lib.rs]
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
WALLET = 'monerousd-wallet-v2/src-tauri/src/lib.rs'
PIN = Path.home() / '.cargo-targets/speed5-tests-cov/pin/deps'
ARCHIVES = {'serde_json': ('libserde_json-63dd260d21f32af9.rlib', 'fa82ebe2a07b72da')}


def grab(text, pattern, what):
    m = re.search(pattern, text, re.M | re.S)
    if not m:
        raise ValueError(f'no {what}')
    return m.group(0)


def free(text, name, pub=False):
    body = grab(text, r'^' + ('pub ' if pub else '') + r'fn ' + re.escape(name) + r'\(.*?^}\n', name)
    return body if pub else 'pub ' + body


def src(rev, path):
    if rev == 'WORK':
        return Path(LANE, path).read_text()
    return subprocess.check_output(['git', '-C', LANE, 'show', f'{rev}:{path}'], text=True, timeout=10)


def fn_body(text, name):
    return grab(text, r'^(?:pub(?:\(crate\))? )?fn ' + re.escape(name) + r'\(.*?^}\n', name)


PRELUDE = r'''
#![allow(dead_code, unused_imports, unused_variables)]
use std::cell::RefCell;
use std::collections::BTreeMap;

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
        0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009,
        0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002,
        0x8000000000000080, 0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001,
        0x8000000080008008];
    const RHO: [u32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
    const PI: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
    fn f(a: &mut [u64; 25]) {
        for rc in RC {
            let mut c = [0u64; 5];
            for x in 0..5 { c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]; }
            for x in 0..5 { let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1); for y in 0..5 { a[y * 5 + x] ^= d; } }
            let mut last = a[1];
            for i in 0..24 { let j = PI[i]; let t = a[j]; a[j] = last.rotate_left(RHO[i]); last = t; }
            for y in 0..5 { let t: [u64; 5] = std::array::from_fn(|x| a[y * 5 + x]); for x in 0..5 { a[y * 5 + x] = t[x] ^ (!t[(x + 1) % 5] & t[(x + 2) % 5]); } }
            a[0] ^= rc;
        }
    }
    let mut st = [0u64; 25];
    let mut msg = data.to_vec();
    msg.push(0x01);
    while msg.len() % 136 != 0 { msg.push(0); }
    let n = msg.len();
    msg[n - 1] |= 0x80;
    for block in msg.chunks(136) {
        for (i, lane) in block.chunks(8).enumerate() { st[i] ^= u64::from_le_bytes(lane.try_into().unwrap()); }
        f(&mut st);
    }
    let mut out = [0u8; 32];
    for i in 0..4 { out[i * 8..i * 8 + 8].copy_from_slice(&st[i].to_le_bytes()); }
    out
}

pub mod usdm_decider { pub mod poseidon2_compress { pub const DIGEST_LANES: usize = 8; pub type Digest = [u64; DIGEST_LANES]; } }
pub mod usdmd_node {
    pub mod spend_frontier {
        use crate::usdm_decider;
        pub type Digest4 = usdm_decider::poseidon2_compress::Digest;
//SPEND_FRONTIER
    }
    pub mod eth_vault {
        pub type Address = [u8; 20];
        pub fn keccak(bytes: &[u8]) -> [u8; 32] { crate::keccak256(bytes) }
//ETH_VAULT
    }
    /// SIMULATED: the coin table's ticker-to-kind rows (S0 reads the real table)
    pub mod bridge_assets {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum AddressKind { NativeRest, Monero, Ethereum, Solana, Zcash }
        pub struct BridgeCoin { pub ticker: &'static str, pub address_kind: AddressKind }
        pub const COINS: &[BridgeCoin] = &[
            BridgeCoin { ticker: "BTC", address_kind: AddressKind::NativeRest }, BridgeCoin { ticker: "XMR", address_kind: AddressKind::Monero },
            BridgeCoin { ticker: "ETH", address_kind: AddressKind::Ethereum }, BridgeCoin { ticker: "SOL", address_kind: AddressKind::Solana },
            BridgeCoin { ticker: "ZEC", address_kind: AddressKind::Zcash },
        ];
        pub fn by_ticker(t: &str) -> Option<&'static BridgeCoin> { COINS.iter().find(|c| c.ticker == t) }
    }
}
pub type Digest4 = usdmd_node::spend_frontier::Digest4;
/// SIMULATED: hex
pub mod hex { pub fn encode(b: impl AsRef<[u8]>) -> String { b.as_ref().iter().map(|x| format!("{x:02x}")).collect() } }
thread_local! {
    pub static FORWARDER: RefCell<[u8; 20]> = RefCell::new([0; 20]);
    pub static CALLS: RefCell<BTreeMap<&'static str, u32>> = RefCell::new(BTreeMap::new());
}
fn count(what: &'static str) { CALLS.with(|c| *c.borrow_mut().entry(what).or_default() += 1); }
fn calls(what: &'static str) -> u32 { CALLS.with(|c| c.borrow().get(what).copied().unwrap_or(0)) }
fn reset() { CALLS.with(|c| c.borrow_mut().clear()); }
/// SIMULATED: the wallet's own derivation of the forwarder from the key row its node names (its EIP-55 text, as the real one returns)
pub fn eth_bridge_deposit_address(d_blind: &Digest4) -> Result<(String, u32, u64), String> {
    count("derive");
    Ok((usdmd_node::eth_vault::address_text(&FORWARDER.with(|f| *f.borrow())), 0, 0))
}
/// SIMULATED: the ZEC custodians' answer, three agreeing
pub mod chain_proxy {
//ZEC_ANSWER
}

//DECIDER

struct T { fails: u32 }
impl T {
    fn check(&mut self, name: &str, ok: bool, what: String) {
        println!("{} {name}: {what}", if ok { "PASS" } else { "FAIL" });
        if !ok { self.fails += 1; }
    }
}

fn main() {
    let mut t = T { fails: 0 };
    let empty: String = keccak256(b"").iter().map(|x| format!("{x:02x}")).collect();
    t.check("K0", empty == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", format!("keccak256(\"\") = {}…", &empty[..16]));
    let at: [u8; 20] = std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(0xa5));
    FORWARDER.with(|f| *f.borrow_mut() = at);
    let served = usdmd_node::eth_vault::address_text(&at);
    let lower = served.to_lowercase();
    let upper = format!("0x{}", served[2..].to_uppercase());
    let mut other = at;
    other[0] ^= 1;
    let other = usdmd_node::eth_vault::address_text(&other);
    let blind: Digest4 = [3, 1, 4, 1, 5, 9, 2, 6];
    let ready = |a: &str| serde_json::json!({ "status": "OK", "reserve_ready": true, "deposit_address": a, "threshold": 2, "validators": 3 });
    let waiting = serde_json::json!({ "status": "OK", "reserve_ready": false, "reason": "no_bonded_quorum" });
    let ask_zec = serde_json::json!({ "status": "OK", "reserve_ready": false, "reason": "ask_custodians" });

    // W1
    reset();
    let w1 = kept_deposit_address("ETH", &ready(&served), &blind, true);
    t.check("W1", w1 == Ok(Some(served.clone())) && calls("derive") == 1, format!("served {served}: kept {w1:?}, derived {} time(s)", calls("derive")));
    // W2
    let mixed = served != lower && served != upper;
    let w2: Vec<_> = [&lower, &upper].iter().map(|s| kept_deposit_address("ETH", &ready(s), &blind, false)).collect();
    t.check("W2", mixed && w2.iter().all(|r| *r == Ok(Some(served.clone()))), format!("served all-lower / all-upper: kept {w2:?} (the forwarder's EIP-55 text is {served})"));
    // W3
    let w3 = kept_deposit_address("ETH", &ready(&other), &blind, true);
    t.check("W3", w3.is_err(), format!("served another forwarder: refused {}", w3.is_err()));
    // W4
    reset();
    let w4: Vec<_> = ["BTC", "XMR", "ETH", "SOL", "ZEC"].iter().map(|c| kept_deposit_address(c, &waiting, &blind, true)).collect();
    t.check("W4", w4.iter().all(|r| *r == Ok(None)) && calls("derive") == 0 && calls("custodians") == 0,
        format!("no bonded quorum: {w4:?}; derived {}, custodians asked {}", calls("derive"), calls("custodians")));
    // W5
    reset();
    let new_swap = kept_deposit_address("ZEC", &ask_zec, &blind, true);
    let asked = calls("custodians");
    let read = kept_deposit_address("ZEC", &ask_zec, &blind, false);
    let other_coin = kept_deposit_address("SOL", &ask_zec, &blind, true);
    t.check("W5", matches!(&new_swap, Ok(Some(a)) if a.starts_with("u1custodians")) && asked == 1 && read == Ok(None) && other_coin == Ok(None) && calls("custodians") == 1,
        format!("ZEC ask_custodians: new swap {new_swap:?} ({asked} ask), status read {read:?}, a SOL answer saying it {other_coin:?}; custodians asked {} in all", calls("custodians")));
    // W6
    reset();
    let texts = [("BTC", "bcrt1pexampleaddressxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), ("XMR", "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge"),
                 ("SOL", "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"), ("ZEC", "u1zecexampleunifiedaddress")];
    let w6: Vec<bool> = texts.iter().map(|(c, a)| kept_deposit_address(c, &ready(a), &blind, true) == Ok(Some(a.to_string()))).collect();
    t.check("W6", w6.iter().all(|k| *k) && calls("derive") == 0, format!("served text kept byte for byte: {w6:?}; derived {}", calls("derive")));
    // W7
    reset();
    let blanks = [serde_json::json!({ "status": "OK", "reserve_ready": true }), ready(""), ready("   \t\n")];
    let w7: Vec<_> = ["BTC", "XMR", "ETH", "SOL", "ZEC"].iter().flat_map(|c| blanks.iter().map(move |b| (c, b)))
        .map(|(c, b)| kept_deposit_address(c, b, &blind, true)).collect();
    let padded = kept_deposit_address("SOL", &ready("  9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin\n"), &blind, false);
    t.check("W7", w7.iter().all(|r| *r == Ok(None)) && calls("derive") == 0 && padded == Ok(Some("9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin".to_string())),
        format!("absent / empty / blank on 5 coins: {} of {} keep nothing; derived {}; padded SOL text kept {padded:?}", w7.iter().filter(|r| **r == Ok(None)).count(), w7.len(), calls("derive")));
//W8
//W9
//S
    println!("{} failed", t.fails);
    std::process::exit(if t.fails == 0 { 0 } else { 1 });
}
'''


def reviewed_buy_cases(lib):
    """Run the address check before order creation. Route validation is a simulated success."""
    buy = fn_body(lib, 'buy_swap_coin')
    if 'reserve_route(row, &deposit_address)' not in buy:
        return '    t.check("W9", false, "reviewed Buy address check absent".to_string());'
    first = buy.index('    let kept = kept_deposit_address(')
    last = buy.index('        if row.deposit_opsec', first)
    guard = buy[first:last].replace('kept_deposit_address(', 'kept_deposit_address_pair(', 1)
    return r"""
    enum DepositReview { Buy(()) }
    let review = |asset: &str, reserve: serde_json::Value| -> Result<bool, String> {
        let reviewed = Some((DepositReview::Buy(()), ()));
        let row = usdmd_node::bridge_assets::by_ticker(asset).unwrap();
        let reserve_route = |_: &usdmd_node::bridge_assets::BridgeCoin, _: &str| Ok::<(), ()>(());
        let mint_blind = blind;
""" + guard + r"""
        }
        Ok(reserve_ready)
    };
    let mut refused = 0;
    let mut waiting = 0;
    for row in usdmd_node::bridge_assets::COINS {
        for response in &blanks {
            let mut r = response.clone();
            r["asset"] = serde_json::json!(row.ticker);
            if review(row.ticker, r).is_err() { refused += 1; }
        }
        if review(row.ticker, serde_json::json!({"reserve_ready":false, "asset":row.ticker})) == Ok(false) {
            waiting += 1;
        }
    }
    let valid = serde_json::json!({"reserve_ready":true,"asset":"SOL","deposit_address":"synthetic"});
    t.check("W9", refused == 15 && waiting == 5 && review("SOL", valid.clone()) == Ok(true)
        && review("BTC", valid).is_err(), format!("{refused}/15 blank ready replies refused, {waiting}/5 forming reserves wait"));
"""


def reads(lib, assets):
    entries = {m.group(1): m.group(2) for m in re.finditer(r'ticker: "([A-Z]+)",.*?address_kind: AddressKind::(\w+),', assets, re.S)}
    want = {'BTC': 'NativeRest', 'XMR': 'Monero', 'ETH': 'Ethereum', 'SOL': 'Solana', 'ZEC': 'Zcash'}
    s0 = all(entries.get(k) == v for k, v in want.items())
    try:
        buy, status = fn_body(lib, 'buy_swap_coin'), fn_body(lib, 'wallet_swap_status_blocking')
    except ValueError:
        return s0, False, False, entries
    # A-F353 (658ffe667) keeps the vault with the address: `kept` is the decider's pair
    s1 = ('kept_deposit_address(&asset, &reserve, &mint_blind, true)?' in buy
          and ('let reserve_ready = deposit_address.is_some();' in buy or 'let reserve_ready = kept.is_some();' in buy)
          and 'eth_bridge_deposit_address' not in buy
          and 'reserve.get("deposit_address")' not in buy)
    s2 = ('kept_deposit_address(&rec.asset, &rj, &b, false)' in status and 'rj.get("deposit_address")' not in status)
    return s0, s1, s2, entries


def build(rev, sabotage=''):
    lib, ev, sf, assets = src(rev, WALLET), src(rev, NODE + 'eth_vault.rs'), src(rev, NODE + 'spend_frontier.rs'), src(rev, NODE + 'bridge_assets.rs')
    for pair in filter(None, sabotage.split('|||')):
        a, b = pair.split('=>>')
        if a not in lib:
            raise SystemExit(f'sabotage text not found: {a!r}')
        lib = lib.replace(a, b)
    s0, s1, s2, entries = reads(lib, assets)
    s = (f'    t.check("S0", {str(s0).lower()}, "the coin table\'s kinds: {entries}".to_string());\n'
         f'    t.check("S1", {str(s1).lower()}, "buy_swap_coin takes the decider\'s address, asking custodians, with no ether check or served copy of its own: {s1}".to_string());\n'
         f'    t.check("S2", {str(s2).lower()}, "wallet_swap_status_blocking takes the decider\'s address without asking, with no served copy: {s2}".to_string());\n')
    decider = fn_body(lib, 'kept_deposit_address')  # raises ValueError on a revision without it
    zec = '    pub fn zec_deposit_address(d_blind_hex: &str) -> Result<String, String> { crate::count("custodians"); Ok(format!("u1custodians{}", &d_blind_hex[..8])) }\n'
    w8 = ''
    if 'Result<Option<(String, Option<u32>)>, String>' in decider:
        # A-F353 (658ffe667): the decider keeps the vault that cut the address. The address claims above read the address; W8 reads
        # the vault: the node's named vault kept, none when it names none, the ZEC custodians' vault kept, an ether vault kept beside
        # its EIP-55 text
        zec = ('    pub fn zec_deposit_address(d_blind_hex: &str) -> Result<(String, Option<u32>), String> {\n'
               '        crate::count("custodians"); Ok((format!("u1custodians{}", &d_blind_hex[..8]), Some(4))) }\n')
        decider = (decider.replace('fn kept_deposit_address(', 'fn kept_deposit_address_pair(', 1)
                   + 'fn kept_deposit_address(asset: &str, reserve: &serde_json::Value, mint_blind: &Digest4, ask: bool) -> Result<Option<String>, String> {\n'
                     '    kept_deposit_address_pair(asset, reserve, mint_blind, ask).map(|k| k.map(|(a, _)| a))\n}\n')
        w8 = ('    // W8\n    reset();\n'
              '    let mut named = ready(&served); named["vault"] = serde_json::json!(3);\n'
              '    let mut sol = ready("9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"); sol["vault"] = serde_json::json!(2);\n'
              '    let w8 = (kept_deposit_address_pair("ETH", &named, &blind, true), kept_deposit_address_pair("SOL", &sol, &blind, true),\n'
              '              kept_deposit_address_pair("BTC", &ready("bcrt1pexample"), &blind, true), kept_deposit_address_pair("ZEC", &ask_zec, &blind, true));\n'
              '    t.check("W8", w8.0 == Ok(Some((served.clone(), Some(3)))) && w8.1 == Ok(Some(("9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin".to_string(), Some(2))))\n'
              '        && w8.2 == Ok(Some(("bcrt1pexample".to_string(), None))) && matches!(&w8.3, Ok(Some((a, Some(4)))) if a.starts_with("u1custodians")),\n'
              '        format!("the vault kept with the address (A-F353): named 3 for ether {:?}, 2 for SOL {:?}, none named {:?}, the ZEC custodians\' 4 {:?}", w8.0, w8.1, w8.2, w8.3));\n')
    parts = {
        '//SPEND_FRONTIER': grab(sf, r'^pub const DIGEST_LANE_BYTES\b[^\n]*\n', 'DIGEST_LANE_BYTES') + free(sf, 'digest_to_lane_bytes', True),
        '//ETH_VAULT': free(ev, 'hex_lower') + free(ev, 'address_text', True) + free(ev, 'parse_address', True),
        '//ZEC_ANSWER': zec,
        '//DECIDER': decider,
        '//W8': w8,
        '//W9': reviewed_buy_cases(lib),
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
    try:
        prog = build(rev, sabotage)
    except ValueError as e:
        s0, s1, s2, _ = reads(src(rev, WALLET), src(rev, NODE + 'bridge_assets.rs'))
        print(f'FAIL S1: buy_swap_coin takes the decider\'s address: {s1}\nFAIL S2: the status read takes the decider\'s address: {s2}')
        print(f'ABSENT on {rev}: {e} (no one decider of the address a swap record keeps)\n2 failed')
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'c.rs').write_text(prog)
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', '-L', 'dependency=' + str(PIN), *externs, 'c.rs', '-o', 'c'], cwd=tmp, capture_output=True, text=True, timeout=120)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
            return 2
        r = subprocess.run(['./c'], cwd=tmp, capture_output=True, text=True, timeout=20)
        print(r.stdout, end='')
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t) * 1000)} ms (coin table rows, the wallet\'s forwarder derivation, the ZEC custodians and hex SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
