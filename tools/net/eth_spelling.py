#!/usr/bin/env python3
# Copyright (c) 2026, The MoneroUSD Protocol
# SPDX-License-Identifier: Apache-2.0
"""A-F350: ONE ETHER DEPOSIT, ONE MINT, WHATEVER SPELLING OF ITS ADDRESS A REQUEST NAMES, isolated.

A deposit's replay id is a hash of the reserve address TEXT (`peg::deposit_id_for_reserve_address`), and the watch reads one balance
for every spelling of an ether address (`eth_watch::key_of`). Before A-F350 the ether ownership check compared PARSED bytes
(`eth_vault::parse_address` takes all-lower, all-upper and EIP-55 text), so after a mint under the served EIP-55 text the all-lower
and all-upper texts carried fresh ids past the replay set and every honest custodian attested them against the same balance. Now
the check compares the derived forwarder's EIP-55 text (`eth_vault::address_text`), as the Bitcoin and Zcash doors compare theirs.

Extracted byte for byte from the revision: `Node::eth_reserve_address_is_vaults_own` (node/value.rs); `parse_address`,
`address_text`, `hex_lower`, `deposit_address`, `FORWARDER_CODE_HASH` with `hex32`, `deposit_tag`, `atoms_of_wei`, `WEI_PER_ATOM`
(eth_vault.rs); `key_of` and `reading` (eth_watch.rs); `deposit_id_for_reserve_address` (peg.rs); `digest_to_lane_bytes` and
`DIGEST_LANE_BYTES` (spend_frontier.rs). Keccak-256 is a plain implementation checked against two published values (K0).
SIMULATED: a key row's vault contract (`key_vault`: a hash of the vault id and members stands in for E2's derivation), the
chain's mintable rows, the watch's cache, and the mint decision around the ownership check: the door's id rule (rpc_http DB-93),
the replay set (peg.rs `confidential_deposit_ids`), then ownership, then a matured balance > 0 (S1 and S2 read that the code has
each of them).

  K0 Keccak-256 of the empty string, and the EIP-55 spelling of eth_watch's own test address, are the published values
  E1 the served text (the forwarder's EIP-55 spelling) is the vault's: its first request mints, the same text again is a Replay
  E2 the hazard exists: the all-lower and all-upper texts parse to the same address, each has its own id, all three read one key
  E3 after the served text mints, the all-lower and all-upper texts mint nothing: the deposit minted once, for its balance
  E4 a spelling first: the all-lower text is refused, the served text then mints once, and the all-upper text nothing
  E5 the served text with spaces around it is the vault's and has the served id (trimmed): a Replay after the mint
  E6 a mixed-case text off the checksum, another tag's forwarder, another vault's, and an address one byte off are refused
  E7 the watch keeps the matured balance after the sweep (`reading` never falls below before): the replay id is the guard
  S1 both coin dispatchers send an ether address to this one check (node/value.rs, read)
  S2 the peg-in check refuses an id the replay set holds, and both mint doors and the apply require the id to be the address
     text's (peg.rs, rpc_http.rs, node.rs, read)

Self-contained: rustc 1.89 and the pinned blake3 archive below; nothing else is read but this tree (or git show <rev>).

    python3 -I -B tools/net/eth_spelling.py <rev|WORK> ['old=>>new|||old2=>>new2' sabotage on node/value.rs]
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


def grab(text, pattern, what):
    m = re.search(pattern, text, re.M | re.S)
    if not m:
        raise ValueError(f'no {what}')
    return m.group(0)


def method(text, name, pub=False):
    body = grab(text, r'^    ' + ('pub ' if pub else r'(?:pub\(crate\) )?') + r'fn ' + re.escape(name) + r'\(.*?^    }\n', name)
    return body if pub else re.sub(r'^    (?:pub\(crate\) )?fn ', '    pub fn ', body, count=1)


def free(text, name, pub=False):
    body = grab(text, r'^' + ('pub ' if pub else '') + r'fn ' + re.escape(name) + r'\(.*?^}\n', name)
    return body if pub else 'pub ' + body

NODE = 'monerousd-node-zkdag/src/'
PIN = Path.home() / '.cargo-targets/speed5-tests-cov/pin/deps'
ARCHIVES = {'blake3': ('libblake3-085a4d32eca70f17.rlib', '7e67ad59d502f9af')}


def src(rev, path):
    if rev == 'WORK':
        return Path(LANE, path).read_text()
    return subprocess.check_output(['git', '-C', LANE, 'show', f'{rev}:{path}'], text=True, timeout=5)


def const(text, name):
    return grab(text, r'^pub const ' + name + r'\b[^\n]*\n', name)


PRELUDE = r'''
#![allow(dead_code, unused_imports, unused_variables)]
use std::collections::{BTreeMap, BTreeSet};

/// Keccak-256 (the original padding, as Ethereum uses it); K0 checks it against published values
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
pub mod spend_frontier {
    use crate::usdm_decider;
    pub type Digest4 = usdm_decider::poseidon2_compress::Digest;
//SPEND_FRONTIER
}
pub mod eth_vault {
    pub type Address = [u8; 20];
    pub fn keccak(bytes: &[u8]) -> [u8; 32] { crate::keccak256(bytes) }
//ETH_VAULT
    pub struct SignerSet;
    /// SIMULATED: the vault contract a key row derives (E2's derivation stands in: a hash of the vault id and members)
    pub fn key_vault(vault: u32, leaf_members: &[([u8; 32], u128)]) -> Option<(SignerSet, Address)> {
        let mut m = vault.to_le_bytes().to_vec();
        for (id, w) in leaf_members { m.extend_from_slice(id); m.extend_from_slice(&w.to_le_bytes()); }
        let h = keccak(&m);
        let mut a = [0u8; 20];
        a.copy_from_slice(&h[12..]);
        Some((SignerSet, a))
    }
}
pub mod eth_watch {
//ETH_WATCH
}
pub mod peg {
//DEPOSIT_ID
}
pub struct BtcRow { pub members: Vec<([u8; 32], u128)> }
pub struct VaultKeyRow { pub btc: BtcRow }
/// SIMULATED node: each vault's mintable key rows, as the chain records them
pub struct Node { pub rows: BTreeMap<u32, Vec<VaultKeyRow>> }
impl Node {
    pub fn vault_keys_mintable(&self, vault: u32) -> Option<Vec<&VaultKeyRow>> {
        self.rows.get(&vault).filter(|r| !r.is_empty()).map(|r| r.iter().collect())
    }
//ETH_OWN
}

/// SIMULATED: the chain's replay set and what it minted
#[derive(Default)]
pub struct Chain { pub replay: BTreeSet<[u8; 32]>, pub minted: u64 }

/// SIMULATED around the real ownership check, in the order the code applies them (S1, S2 read it): the door's id rule, the replay
/// set, ownership, then a matured balance
pub fn mint(n: &Node, c: &mut Chain, watch: &BTreeMap<String, u64>, vault: u32, addr: &str, blind: &spend_frontier::Digest4) -> &'static str {
    let id = peg::deposit_id_for_reserve_address(addr);
    if c.replay.contains(&id) { return "REPLAY"; }
    if !n.eth_reserve_address_is_vaults_own(vault, addr, blind) { return "NOT_VAULTS"; }
    let Some(k) = eth_watch::key_of(addr) else { return "UNREAD" };
    let matured = watch.get(&k).copied().unwrap_or(0);
    if matured == 0 { return "UNFUNDED"; }
    c.replay.insert(id);
    c.minted += matured;
    "MINTED"
}

struct T { fails: u32 }
impl T {
    fn check(&mut self, name: &str, ok: bool, what: String) {
        println!("{} {name}: {what}", if ok { "PASS" } else { "FAIL" });
        if !ok { self.fails += 1; }
    }
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

fn main() {
    let mut t = T { fails: 0 };
    // K0
    let empty = hex(&keccak256(b""));
    let sample = eth_vault::parse_address("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").map(|a| eth_vault::address_text(&a));
    t.check("K0", empty == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        && sample.as_deref() == Some("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
        format!("keccak256(\"\") = {}…, EIP-55 of eth_watch's test address = {:?}", &empty[..16], sample));

    let members = |s: u8| vec![([s; 32], 1u128), ([s + 1; 32], 1u128)];
    let node = Node { rows: BTreeMap::from([(0, vec![VaultKeyRow { btc: BtcRow { members: members(1) } }]),
                                            (1, vec![VaultKeyRow { btc: BtcRow { members: members(9) } }])]) };
    let blind: spend_frontier::Digest4 = [7, 1, 2, 3, 4, 5, 6, 8];
    let other: spend_frontier::Digest4 = [8, 1, 2, 3, 4, 5, 6, 8];
    let fwd = |vault: u32, b: &spend_frontier::Digest4| {
        let (_, v) = eth_vault::key_vault(vault, &members(if vault == 0 { 1 } else { 9 })).unwrap();
        eth_vault::deposit_address(&v, &eth_vault::deposit_tag(&spend_frontier::digest_to_lane_bytes(b)))
    };
    let at = fwd(0, &blind);
    let served = eth_vault::address_text(&at);
    let lower = format!("0x{}", hex(&at));
    let upper = format!("0x{}", hex(&at).to_uppercase());
    let deposit = 1_000_000_000u64; // one ether in gwei atoms
    let watch = BTreeMap::from([(eth_watch::key_of(&served).unwrap(), deposit)]);
    let mixed = served.contains(|c: char| c.is_ascii_lowercase()) && served.contains(|c: char| c.is_ascii_uppercase());

    // E1
    let mut c = Chain::default();
    let (a, b) = (mint(&node, &mut c, &watch, 0, &served, &blind), mint(&node, &mut c, &watch, 0, &served, &blind));
    t.check("E1", a == "MINTED" && b == "REPLAY" && c.minted == deposit, format!("served {served}: first {a}, again {b}, minted {}", c.minted));

    // E2
    let parsed: Vec<_> = [&served, &lower, &upper].iter().map(|s| eth_vault::parse_address(s)).collect();
    let ids: BTreeSet<_> = [&served, &lower, &upper].iter().map(|s| peg::deposit_id_for_reserve_address(s)).collect();
    let keys: BTreeSet<_> = [&served, &lower, &upper].iter().map(|s| eth_watch::key_of(s)).collect();
    t.check("E2", mixed && parsed.iter().all(|p| *p == Some(at)) && ids.len() == 3 && keys.len() == 1,
        format!("served text is mixed case: {mixed}; all three parse to one address: {}; distinct ids: {}; watch keys: {}",
            parsed.iter().all(|p| *p == Some(at)), ids.len(), keys.len()));

    // E3
    let (l, u) = (mint(&node, &mut c, &watch, 0, &lower, &blind), mint(&node, &mut c, &watch, 0, &upper, &blind));
    t.check("E3", l == "NOT_VAULTS" && u == "NOT_VAULTS" && c.minted == deposit,
        format!("after the served mint: all-lower {l}, all-upper {u}; minted {} for a deposit of {deposit}", c.minted));

    // E4
    let mut c2 = Chain::default();
    let r: Vec<_> = [&lower, &served, &upper].iter().map(|s| mint(&node, &mut c2, &watch, 0, s, &blind)).collect();
    t.check("E4", r == ["NOT_VAULTS", "MINTED", "NOT_VAULTS"] && c2.minted == deposit, format!("all-lower, served, all-upper: {r:?}; minted {}", c2.minted));

    // E5
    let padded = format!("  {served}\n");
    let own = node.eth_reserve_address_is_vaults_own(0, &padded, &blind);
    let same = peg::deposit_id_for_reserve_address(&padded) == peg::deposit_id_for_reserve_address(&served);
    let p = mint(&node, &mut c, &watch, 0, &padded, &blind);
    t.check("E5", own && same && p == "REPLAY", format!("padded served text is the vault's: {own}; same id: {same}; after the mint: {p}"));

    // E6
    let flip: String = served.char_indices().map(|(i, ch)| if i > 1 && ch.is_ascii_alphabetic() && i == served.rfind(|x: char| x.is_ascii_alphabetic()).unwrap() {
        if ch.is_ascii_lowercase() { ch.to_ascii_uppercase() } else { ch.to_ascii_lowercase() } } else { ch }).collect();
    let tag_other = eth_vault::address_text(&fwd(0, &other));
    let vault_other = eth_vault::address_text(&fwd(1, &blind));
    let mut near = at;
    near[19] ^= 1;
    let near = eth_vault::address_text(&near);
    let refused: Vec<bool> = [&flip, &tag_other, &vault_other, &near].iter().map(|s| !node.eth_reserve_address_is_vaults_own(0, s, &blind)).collect();
    t.check("E6", refused.iter().all(|r| *r), format!("refused: off-checksum {}, another tag {}, another vault {}, one byte off {}", refused[0], refused[1], refused[2], refused[3]));

    // E7
    let after = eth_watch::reading(deposit, 0, 0);
    t.check("E7", after == Some((deposit, 0)), format!("after the sweep the watch reads {after:?}: the balance stays matured"));
//S
    println!("{} failed", t.fails);
    std::process::exit(if t.fails == 0 { 0 } else { 1 });
}
'''


def build(rev, sabotage=''):
    val, ev, ew, peg, sf, rpc, nd = (src(rev, NODE + f) for f in (
        'node/value.rs', 'eth_vault.rs', 'eth_watch.rs', 'peg.rs', 'spend_frontier.rs', 'rpc_http.rs', 'node.rs'))
    for pair in filter(None, sabotage.split('|||')):
        a, b = pair.split('=>>')
        if a not in val:
            raise SystemExit(f'sabotage text not found: {a!r}')
        val = val.replace(a, b)
    hex32 = grab(ev, r'^const fn hex32\(.*?^\}\n', 'hex32')
    s1 = (re.search(r'AddressKind::Ethereum => self\.eth_reserve_address_is_vaults_own\(self\.vault_here\(\), address, d_blind\)', val) is not None
          and re.search(r'AddressKind::Ethereum => self\.eth_reserve_address_is_vaults_own\(vault, address, d_blind\)', val) is not None)
    replay = re.search(r'if self\.confidential_deposit_ids\.contains\(&deposit_id\) \{\s*return Err\(PegOutcome::Replay\);', peg) is not None
    doors = len(re.findall(r'deposit_id != crate::peg::deposit_id_for_reserve_address\(&reserve_address\)', rpc))
    apply = 'crate::peg::deposit_id_for_reserve_address(&leg.reserve_address) != *leg_deposit' in nd
    s = (f'    t.check("S1", {str(s1).lower()}, "reserve_address_is_ours and reserve_address_is_vaults send Ethereum to eth_reserve_address_is_vaults_own: {s1}".to_string());\n'
         f'    t.check("S2", {str(replay and doors >= 2 and apply).lower()}, "peg-in check refuses a held id: {replay}; doors requiring the id from the address text: {doors}; the apply too: {apply}".to_string());\n')
    parts = {
        '//SPEND_FRONTIER': const(sf, 'DIGEST_LANE_BYTES') + free(sf, 'digest_to_lane_bytes', True),
        '//ETH_VAULT': (const(ev, 'WEI_PER_ATOM') + hex32 + const(ev, 'FORWARDER_CODE_HASH') + free(ev, 'hex_lower')
                        + ''.join(free(ev, n, True) for n in ('address_text', 'parse_address', 'deposit_address', 'deposit_tag', 'atoms_of_wei'))),
        '//ETH_WATCH': free(ew, 'key_of', True) + free(ew, 'reading', True),
        '//DEPOSIT_ID': free(peg, 'deposit_id_for_reserve_address', True),
        '//ETH_OWN': method(val, 'eth_reserve_address_is_vaults_own', True),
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
        print(f'ABSENT on {rev}: {e}')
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
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t) * 1000)} ms (key rows, vault contract, watch cache and the mint decision around the check SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
