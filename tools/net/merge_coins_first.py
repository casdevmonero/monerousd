#!/usr/bin/env python3
"""A-F358 (lane claude-bridge, 2026-12-15) — isolated proof that a vault merge is accepted only once the receiving custodian's own
sources show the coins the merged ledgers will count on EVERY chain whose ledgers move, Ether, Solana and Zcash included.

Before: `Node::vault_merge_posts` named a need for Bitcoin and Monero only, so a merge moving the retiring vault's Ether, SOL or
Zcash ledgers named no need for those chains and `own_vault_merge_sigs` signed the acceptance with no reading of those coins at all:
the receiving vault took on ledgers whose coins nobody had moved or seen.

Extracted from the revision, byte for byte: node.rs `vault_merge_posts`, `merge_chain_of` (A-F358), `own_vault_merge_sigs`,
`vault_coins_to` (A-F358), `own_vault_coins_leaving`; bridge_assets.rs `by_psm_ledger`, `by_coin_ledger` and every row's two ledger
ids; peg.rs every ledger id the code names.
SIMULATED: the openings' blinds and commitments (a sum and a hash: the subject is which chains need a reading, not the curve), the
signature (a hash keyed by the secret), the chain's merge record (`vault_merge_due`) and the receiving custodian's two openings of
each kind (`vault_merge_inputs`, the real one's shape: `(kind, its own opening, the retiring vault's when that kind moved)`).

Claims (receiving vault 0, retiring vault 1; a need is the receiving vault's reserve plus the retiring vault's, over both of a chain's
ledger kinds):
  N1  Ether alone moves: no Ether reading, no acceptance
  N2  Ether reading one atom short of the need: no acceptance
  N3  Ether reading at the need: the acceptance is signed (once, over the posts)
  N4  the same three for Solana
  N5  the same three for Zcash
  N6  Bitcoin and Ether move: a Bitcoin reading at its need alone signs nothing; both readings at need sign
  N7  Bitcoin alone (as before): none with no reading or one sat short, signed at need
  N8  a chain whose merged ledgers count nothing needs no reading (no Monero wallet, Monero reserve 0: signed)
  N9  a moved ledger kind no coin carries: no acceptance (fail closed)
  N10 the needs: one per chain whose ledgers move, by coin-ledger id ascending, each the two vaults' reserves over both its kinds
  N11 the retiring vault's custodian signs the release and no acceptance, readings or not
  N12 the one target: while vault 1's merge into 0 is due its coins go to 0 (`vault_coins_to`), every other vault's stay home,
      vault 1's custodians read their coins leaving; with no merge due every vault's coins stay home

    python3 -I -B merge_coins_first.py <rev|WORK> ['old=>>new' sabotages, '|||' between]

Exit 1 on any failed claim.
"""
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from floor_witness import grab, method, src, top_fn  # noqa: E402

NODE = 'monerousd-node-zkdag/src/'
IDS = ('NATIVE_PEG_ASSET_ID', 'XMR_PEG_ASSET_ID', 'ETH_PEG_ASSET_ID', 'SOL_PEG_ASSET_ID', 'ZEC_PEG_ASSET_ID',
       'COIN_BTC_ASSET_ID', 'COIN_XMR_ASSET_ID', 'COIN_ETH_ASSET_ID', 'COIN_SOL_ASSET_ID', 'COIN_ZEC_ASSET_ID')

PRELUDE = r'''
#![allow(dead_code, unused_imports, unused_variables)]
use std::collections::BTreeMap;
pub mod spend_frontier { pub type Digest4 = [u64; 4]; }
pub mod peg {
    use crate::spend_frontier::Digest4;
//IDS
    pub type Opening = (u128, Digest4, u128, Digest4);
    pub type MergePost = (u32, (Digest4, Digest4));
    fn h(parts: &[u64]) -> Digest4 {
        // SIMULATED commitment: a fold of the parts (distinct openings give distinct posts in these cases)
        let mut x = 0xcbf2_9ce4_8422_2325u64;
        for p in parts { x = (x ^ p).wrapping_mul(0x100_0000_01b3); }
        [x, x.rotate_left(13), x.rotate_left(29), x.rotate_left(41)]
    }
    pub struct PegLedger;
    impl PegLedger {
        pub fn opening_after_vault_merge(into_open: Opening, from_open: Opening) -> Option<Opening> {
            Some((into_open.0.checked_add(from_open.0)?, h(&[into_open.1[0], from_open.1[0], 1]), into_open.2.checked_add(from_open.2)?, h(&[into_open.3[0], from_open.3[0], 2])))
        }
        pub fn commits_of_opening(r: u128, rb: Digest4, m: u128, mb: Digest4) -> (Digest4, Digest4) {
            (h(&[r as u64, (r >> 64) as u64, rb[0]]), h(&[m as u64, (m >> 64) as u64, mb[0]]))
        }
        pub fn vault_merge_release_msg(&self, from: u32, into: u32) -> Vec<u8> {
            let mut m = b"release".to_vec();
            m.extend_from_slice(&from.to_le_bytes());
            m.extend_from_slice(&into.to_le_bytes());
            m
        }
        pub fn vault_merge_accept_msg(&self, from: u32, into: u32, posts: &[MergePost]) -> Vec<u8> {
            let mut m = b"accept".to_vec();
            m.extend_from_slice(&from.to_le_bytes());
            m.extend_from_slice(&into.to_le_bytes());
            for (a, (r, k)) in posts {
                m.extend_from_slice(&a.to_le_bytes());
                m.extend_from_slice(&r[0].to_le_bytes());
                m.extend_from_slice(&k[0].to_le_bytes());
            }
            m
        }
    }
}
pub mod bridge_assets {
    pub struct BridgeCoin { pub psm_ledger: Option<u32>, pub coin_ledger: u32 }
    pub const COINS: &[BridgeCoin] = &[
//ROWS
    ];
//LOOKUPS
}
pub mod pqauth {
    pub fn pubkey_id(pk: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in pk.iter().enumerate() { out[i % 32] ^= *b; }
        out
    }
    // SIMULATED: a signature is the message tagged by the secret
    pub fn ml_dsa_sign(msg: &[u8], sk: &[u8]) -> Option<Vec<u8>> { let mut s = sk.to_vec(); s.extend_from_slice(msg); Some(s) }
}
pub mod vault_merge_tx {
    pub const MAX_RELEASE_ATTESTORS: usize = 64;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct VaultMergeHeader { pub from: u32, pub into: u32 }
    #[derive(Clone, Debug)]
    pub struct VaultMergeSig { pub header: VaultMergeHeader, pub posts: Option<Vec<crate::peg::MergePost>>, pub pubkey: Vec<u8>, pub sig: Vec<u8> }
}
pub struct Validators { pub ids: usize }
impl Validators {
    pub fn custody_ids(&self) -> std::collections::HashSet<[u8; 32]> { (0..self.ids).map(|i| [i as u8; 32]).collect() }
}
pub struct MergeProveInputs { pub from: u32, pub into: u32, pub kinds: Vec<(u32, peg::Opening, Option<peg::Opening>)> }
pub struct Node {
    pub peg: peg::PegLedger,
    pub me: Option<[u8; 32]>,
    pub due: Option<(u32, u32)>,
    pub here: u32,
    pub kinds: Vec<(u32, peg::Opening, Option<peg::Opening>)>,
    pub validators: Validators,
}
impl Node {
    pub fn custodian_id(&self) -> Option<[u8; 32]> { self.me }
    pub fn vault_merge_due(&self) -> Option<(u32, u32)> { self.due }
    pub fn vault_here(&self) -> u32 { self.here }
    /// SIMULATED: the real one's shape (`(kind, own opening, the retiring vault's when moved)`, for the receiving vault only)
    pub fn vault_merge_inputs(&self) -> Option<MergeProveInputs> {
        self.custodian_id()?;
        let (from, into) = self.due?;
        (self.here == into).then(|| MergeProveInputs { from, into, kinds: self.kinds.clone() })
    }
//SPLICED
}
'''

MAIN = r'''
use peg::*;
static mut FAILS: u32 = 0;
fn claim(id: &str, ok: bool, what: &str) {
    if ok { println!("PASS {id}: {what}"); } else { println!("FAIL {id}: {what}"); unsafe { FAILS += 1 }; }
}
const PK: &[u8] = &[7u8; 32];
const SK: &[u8] = &[9u8; 32];
fn op(r: u128, tag: u64) -> Opening { (r, [tag; 4], r / 2, [tag + 100; 4]) }
fn node(here: u32, kinds: Vec<(u32, Opening, Option<Opening>)>) -> Node {
    Node { peg: PegLedger, me: Some(pqauth::pubkey_id(PK)), due: Some((1, 0)), here, kinds, validators: Validators { ids: 200 } }
}
//ACCEPTS
fn reading(rs: &[(u32, u128)]) -> impl Fn(u32) -> Option<u128> + '_ { move |c| rs.iter().find(|(k, _)| *k == c).map(|(_, v)| *v) }
/// both of a coin's kinds moved: the USDm ledger (own 300 + retiring 200) and the coin ledger (own 40 + retiring 10)
fn coin_kinds(psm: u32, coin: u32, tag: u64) -> Vec<(u32, Opening, Option<Opening>)> {
    vec![(psm, op(300, tag), Some(op(200, tag + 1))), (coin, op(40, tag + 2), Some(op(10, tag + 3)))]
}
const NEED: u128 = 300 + 200 + 40 + 10;

fn three(id: &str, name: &str, psm: u32, coin: u32, tag: u64) {
    let n = node(0, coin_kinds(psm, coin, tag));
    let none = accepts(&n, &reading(&[]));
    let short = accepts(&n, &reading(&[(coin, NEED - 1)]));
    let at = sigs(&n, &reading(&[(coin, NEED)]));
    claim(&format!("{id}a"), none.is_none(), &format!("⛔ {name} alone moves: an acceptance was signed with no {name} reading (signed: {})", none.is_some()));
    claim(&format!("{id}b"), short.is_none(), &format!("⛔ {name} reading one atom short of the merged ledgers' {NEED}: an acceptance was signed (signed: {})", short.is_some()));
    claim(&format!("{id}c"), at.len() == 1 && at[0].posts.as_ref().is_some_and(|p| p.len() == 2), &format!("{name} reading at the need: one acceptance over the two moved kinds (got {} signature(s))", at.len()));
}

fn main() {
    three("N1", "Ether", ETH_PEG_ASSET_ID, COIN_ETH_ASSET_ID, 10);
    three("N4", "Solana", SOL_PEG_ASSET_ID, COIN_SOL_ASSET_ID, 20);
    three("N5", "Zcash", ZEC_PEG_ASSET_ID, COIN_ZEC_ASSET_ID, 30);

    // N6: Bitcoin and Ether move together
    let mut k = coin_kinds(NATIVE_PEG_ASSET_ID, COIN_BTC_ASSET_ID, 40);
    k.extend(coin_kinds(ETH_PEG_ASSET_ID, COIN_ETH_ASSET_ID, 50));
    let n = node(0, k);
    let btc_only = accepts(&n, &reading(&[(COIN_BTC_ASSET_ID, NEED)]));
    let both = accepts(&n, &reading(&[(COIN_BTC_ASSET_ID, NEED), (COIN_ETH_ASSET_ID, NEED)]));
    claim("N6a", btc_only.is_none(), &format!("⛔ Bitcoin and Ether move: a Bitcoin reading alone signed the acceptance (signed: {})", btc_only.is_some()));
    claim("N6b", both.is_some(), "Bitcoin and Ether readings both at need: the acceptance is signed");

    // N7: Bitcoin alone, as before
    let n = node(0, coin_kinds(NATIVE_PEG_ASSET_ID, COIN_BTC_ASSET_ID, 60));
    claim("N7", accepts(&n, &reading(&[])).is_none() && accepts(&n, &reading(&[(COIN_BTC_ASSET_ID, NEED - 1)])).is_none() && accepts(&n, &reading(&[(COIN_BTC_ASSET_ID, NEED)])).is_some(),
          "Bitcoin alone: none with no reading or one sat short, signed at need (unchanged)");

    // N8: Monero's merged ledgers count nothing; Bitcoin's are seen
    let mut k = coin_kinds(NATIVE_PEG_ASSET_ID, COIN_BTC_ASSET_ID, 70);
    k.push((XMR_PEG_ASSET_ID, op(0, 80), Some(op(0, 81))));
    let n = node(0, k);
    claim("N8", accepts(&n, &reading(&[(COIN_BTC_ASSET_ID, NEED)])).is_some(), "a chain whose merged ledgers count nothing needs no reading (no Monero wallet, Monero reserves 0: signed)");

    // N9: a moved kind no coin row carries
    let mut k = coin_kinds(NATIVE_PEG_ASSET_ID, COIN_BTC_ASSET_ID, 90);
    let stray = (0..64u32).find(|a| !bridge_assets::COINS.iter().any(|c| c.psm_ledger == Some(*a) || c.coin_ledger == *a)).unwrap();
    k.push((stray, op(5, 95), Some(op(5, 96))));
    let n = node(0, k);
    let got = accepts(&n, &reading(&(0..64u32).map(|c| (c, 1u128 << 100)).collect::<Vec<_>>()));
    claim("N9", got.is_none(), &format!("⛔ a moved ledger kind ({stray}) no coin carries: an acceptance was signed with every reading huge (signed: {})", got.is_some()));

    // N10: the needs, by chain
    let mut k = coin_kinds(ZEC_PEG_ASSET_ID, COIN_ZEC_ASSET_ID, 100);
    k.extend(coin_kinds(NATIVE_PEG_ASSET_ID, COIN_BTC_ASSET_ID, 110));
    k.push((ETH_PEG_ASSET_ID, op(70, 120), Some(op(30, 121))));
    k.push((COIN_ETH_ASSET_ID, op(9, 122), None));
    k.push((SOL_PEG_ASSET_ID, op(1000, 130), None));
    let n = node(0, k);
    let mut want = vec![(COIN_BTC_ASSET_ID, NEED), (COIN_ETH_ASSET_ID, 70 + 30 + 9), (COIN_ZEC_ASSET_ID, NEED)];
    want.sort();
    let got = needs_of(&n);
    claim("N10", got.as_ref() == Some(&want), &format!("the needs: one per chain whose ledgers move, ascending, both vaults' reserves over both kinds; Solana unmoved names none (want {want:?}, got {got:?})"));

    // N11: the retiring vault's custodian
    let n = node(1, coin_kinds(ETH_PEG_ASSET_ID, COIN_ETH_ASSET_ID, 140));
    let s = sigs(&n, &reading(&[(COIN_ETH_ASSET_ID, NEED)]));
    claim("N11", s.len() == 1 && s[0].posts.is_none(), &format!("the retiring vault's custodian signs the release and no acceptance ({} signature(s))", s.len()));

//TARGET
    if unsafe { FAILS } > 0 { std::process::exit(1); }
}
'''

TARGET_NEW = r'''
    let mut n = node(1, vec![]);
    let due = (n.vault_coins_to(1), n.vault_coins_to(0), n.vault_coins_to(2), n.own_vault_coins_leaving());
    n.here = 0;
    let recv = n.own_vault_coins_leaving();
    n.due = None;
    n.here = 1;
    let idle = (n.vault_coins_to(1), n.vault_coins_to(0), n.own_vault_coins_leaving());
    claim("N12", due == (0, 0, 2, true) && !recv && idle == (1, 0, false), &format!("the one target: merge 1->0 due {due:?} (want (0, 0, 2, true)), the receiver's coins stay ({recv}), none due {idle:?} (want (1, 0, false))"));
'''
TARGET_OLD = '    claim("N12", false, "this revision has no `vault_coins_to`: no one target the coin lanes read");\n'

ACCEPTS_NEW = r'''
fn sigs(n: &Node, seen: &dyn Fn(u32) -> Option<u128>) -> Vec<vault_merge_tx::VaultMergeSig> { n.own_vault_merge_sigs(PK, SK, seen) }
fn needs_of(n: &Node) -> Option<Vec<(u32, u128)>> { n.vault_merge_posts().map(|(_, _, needs)| needs) }
'''
ACCEPTS_OLD = r'''
fn sigs(n: &Node, seen: &dyn Fn(u32) -> Option<u128>) -> Vec<vault_merge_tx::VaultMergeSig> { n.own_vault_merge_sigs(PK, SK, seen(COIN_BTC_ASSET_ID), seen(COIN_XMR_ASSET_ID)) }
fn needs_of(n: &Node) -> Option<Vec<(u32, u128)>> {
    n.vault_merge_posts().map(|(_, _, b, x)| [(COIN_BTC_ASSET_ID, b), (COIN_XMR_ASSET_ID, x)].into_iter().filter_map(|(c, v)| Some((c, v?))).collect())
}
'''
ACCEPTS_BOTH = r'''
fn accepts(n: &Node, seen: &dyn Fn(u32) -> Option<u128>) -> Option<Vec<MergePost>> { sigs(n, seen).into_iter().find_map(|s| s.posts) }
'''


def build(rev, sabotage=''):
    node, peg, assets = (src(rev, NODE + f) for f in ('node.rs', 'peg.rs', 'bridge_assets.rs'))
    new = 'pub fn merge_chain_of(' in node
    ids = ''.join('    ' + grab(peg, r'^pub const ' + i + r': u32 = \d+;', i) + '\n' for i in IDS)
    rows = ''.join(f'        BridgeCoin {{ psm_ledger: {p}, coin_ledger: {c} }},\n'
                   for p, c in re.findall(r'psm_ledger: (Some\(crate::peg::\w+\)|None),.*?coin_ledger: (crate::peg::\w+),', assets, re.S))
    looks = top_fn(assets, 'by_psm_ledger') + top_fn(assets, 'by_coin_ledger')
    spliced = method(node, 'vault_merge_posts') + method(node, 'own_vault_merge_sigs') + method(node, 'own_vault_coins_leaving')
    if new:
        spliced += method(node, 'merge_chain_of') + method(node, 'vault_coins_to')
    # the attributes the extractor leaves above a method are dropped by it; the bodies are byte for byte
    prog = PRELUDE.replace('//IDS', ids).replace('//ROWS', rows).replace('//LOOKUPS', looks).replace('//SPLICED', spliced)
    prog += MAIN.replace('//ACCEPTS', (ACCEPTS_NEW if new else ACCEPTS_OLD) + ACCEPTS_BOTH).replace('//TARGET', TARGET_NEW if new else TARGET_OLD)
    for pair in filter(None, sabotage.split('|||')):
        a, b = pair.split('=>>')
        if a not in prog:
            raise SystemExit(f'sabotage text not found: {a!r}')
        prog = prog.replace(a, b)
    return prog


def run(rev='WORK', sabotage=''):
    t = time.monotonic()
    prog = build(rev, sabotage)
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'c.rs').write_text(prog)
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', '-O', 'c.rs', '-o', 'c'], cwd=tmp, capture_output=True, text=True, timeout=120)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
            return 2
        r = subprocess.run(['./c'], cwd=tmp, capture_output=True, text=True, timeout=20)
        print(r.stdout, end='')
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t) * 1000)} ms (openings, commitments, signatures and the merge record SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
