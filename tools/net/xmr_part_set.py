#!/usr/bin/env python3
"""A-F362 Monero (lane claude-bridge, 2026-12-15) — isolated proof that a Monero rebalance move is proposed and signed only from the
wallet of the key that carved the part.

A-F362 made a cancel need two thirds of the carve's key (`PegLedger::vault_part_row`) in members, and closed the move once the
vault's key is replaced. The Monero lane signs from this custodian's custody wallet, whose set is the vault's CURRENT SEATS
(`XmrPayoutLane::tick`: set_id(custody_set_here) == the wallet's). Seats can change while the carve's key stays current (a key is
taken only at rotation); a wallet built for the new seats is another set, and two thirds of it need not meet two thirds of the
carve's key in any member. `XmrPayoutLane::rebalance_set_is_carve_key` makes the wallet the carve key's: the proposer
(`tick`'s part_due) and the judge (`verify_rebalance`) both require it.

Extracted from the revision, byte for byte: xmr_payout.rs `verify_rebalance`, `tick`'s part_due line and (where it exists)
`rebalance_set_is_carve_key`; xmr_custody.rs `set_id`, `threshold`; quorum_math.rs `two_thirds_met`; peg.rs `vault_part_row`.
SIMULATED: the wallet's reading of a transaction set (`describe_multisig`), the destination, the part's opening, the fee checks, the
gate (`rebalance_move_open`, proven in rebalance_move_gate.py and rebalance_cancel_rows.py), the consent.

Claims (vault 1: its key since tick 10 is A..F, the part opened at 20; seats now E, F, J1..J4, no take yet):
  X1 a round from the carve key's wallet is signed, and its proposer proposes
  X2 a round from the wallet of the seats now (E, F, J1..J4) is refused, and its proposer does not propose
  X3 the set is the members, not their order: the carve key's members listed in another order are the same wallet
  X4 no slot, no carve key: refused, not proposed
  X5 the rest of the judge still decides: a set paying another address is refused from the carve key's wallet
  X6 two thirds of one set's members always share one: Monero's threshold(n) plus the least count two_thirds_met takes exceeds n,
     n = 1..64
  X7 a custodian that signed this part's move (its lock) does not propose another

    python3 -I -B xmr_part_set.py <rev|WORK> ['old=>>new' sabotages, '|||' between]

Exit 1 on any failed claim.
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

NODE = 'monerousd-node-zkdag/src/'

PRELUDE = r'''
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
use std::collections::BTreeMap;
pub mod quorum_math {
//QM
}
//SETID
//THRESH
pub mod peg {
    pub const XMR_PEG_ASSET_ID: u32 = 2;
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct VaultKeyRow { pub members: Vec<[u8; 32]>, pub since_tick: u64, pub replaced_tick: Option<u64> }
    #[derive(Clone, Debug)]
    pub struct VaultPart { pub opened_tick: u64 }
    #[derive(Clone, Default)]
    pub struct PegLedger { pub vault_parts: BTreeMap<u32, VaultPart>, pub keys: BTreeMap<u32, Vec<VaultKeyRow>> }
    use std::collections::BTreeMap;
    impl PegLedger {
        pub fn vault_keys(&self, v: u32) -> &[VaultKeyRow] { self.keys.get(&v).map_or(&[], |k| k.as_slice()) }
//PART_ROW
    }
}
/// SIMULATED node: the chain's slots and keys, this custodian's vault, the gate and the consent
pub struct Node { pub peg: peg::PegLedger, pub open: bool }
impl Node {
    pub fn peg(&self) -> &peg::PegLedger { &self.peg }
    pub fn vault_here(&self) -> u32 { 1 }
    pub fn rebalance_move_open(&self, _from: u32) -> bool { self.open }
    pub fn rebalance_send_key(&self, _from: u32) -> Option<peg::VaultKeyRow> { Some(peg::VaultKeyRow::default()) }
    pub fn rebalance_fee_carried(&self, _from: u32, _asset: u32, _fee: u64) -> bool { true }
}
pub struct Rcpt { pub address: String, pub amount: u64 }
/// SIMULATED wallet: what it reads a transaction set to pay
pub struct WalletRpc { pub pays: String }
impl WalletRpc {
    pub fn describe_multisig(&self, _txset: &[u8]) -> Result<(Vec<Rcpt>, u64), String> { Ok((vec![Rcpt { address: self.pays.clone(), amount: PART - 30 }], 30)) }
}
pub struct PayoutMsg { pub set_id: [u8; 32], pub legs: Vec<[u8; 32]>, pub txset: Vec<u8> }
impl PayoutMsg { pub fn id(&self) -> [u8; 32] { *blake3::hash(&self.set_id).as_bytes() } }
pub struct XmrBook { pub locks: BTreeMap<[u8; 32], [u8; 32]> }
pub struct XmrPayoutLane { pub book: XmrBook }
const PART: u64 = 1_000;
impl XmrPayoutLane {
    /// SIMULATED: the part's opening, its destination and the fee rule (unchanged by this proof)
    fn rebalance_atomic(_node: &Node, _from: u32) -> Option<u64> { Some(PART) }
    fn rebalance_dest(_node: &Node, _from: u32, _key: &peg::VaultKeyRow) -> Option<([u8; 8], String)> { Some(([0; 8], "dest".to_string())) }
    fn fee_ok(_fee: u64, _txset: &[u8]) -> bool { true }
//VERIFY
//CARVE
    pub fn part_due(&self, node: &Node, here: u32, part_id: Option<[u8; 32]>, sid: [u8; 32]) -> bool {
//PART_DUE
        part_due
    }
}

fn id(n: u8) -> [u8; 32] { [n; 32] }
fn ids(ns: &[u8]) -> Vec<[u8; 32]> { ns.iter().map(|n| id(*n)).collect() }
fn claim(failed: &mut u32, cid: &str, ok: bool, what: &str) {
    println!("{} {cid} {what}", if ok { "PASS" } else { "FAIL" });
    if !ok { *failed += 1; }
}
fn main() {
    let mut failed = 0u32;
    let (a, b, c, d, e, f, j1, j2, j3, j4) = (1u8, 2, 3, 4, 5, 6, 11, 12, 13, 14);
    let mut carve = ids(&[a, b, c, d, e, f]);
    carve.sort_unstable();
    let mut p = peg::PegLedger::default();
    p.keys.insert(1, vec![peg::VaultKeyRow { members: carve.clone(), since_tick: 10, replaced_tick: None }]);
    p.vault_parts.insert(1, peg::VaultPart { opened_tick: 20 });
    let node = Node { peg: p.clone(), open: true };
    let lane = XmrPayoutLane { book: XmrBook { locks: BTreeMap::new() } };
    let leg = [0x77u8; 32];
    let wallet = WalletRpc { pays: "dest".into() };
    let round = |members: &[[u8; 32]]| PayoutMsg { set_id: set_id(members), legs: vec![leg], txset: vec![1] };
    let carve_set = set_id(&carve);
    let seats_now = ids(&[e, f, j1, j2, j3, j4]);
    let now_set = set_id(&seats_now);

    let x1 = (lane.verify_rebalance(&round(&carve), &node, &wallet).is_some(), lane.part_due(&node, 1, Some(leg), carve_set));
    claim(&mut failed, "X1", x1 == (true, true), &format!("the carve key's wallet: signed {}, proposed {}", x1.0, x1.1));
    let x2 = (lane.verify_rebalance(&round(&seats_now), &node, &wallet).is_some(), lane.part_due(&node, 1, Some(leg), now_set));
    claim(&mut failed, "X2", x2 == (false, false), &format!("the seats-now wallet (E, F, J1..J4), the carve's key still current: signed {}, proposed {}", x2.0, x2.1));
    let reordered: Vec<[u8; 32]> = carve.iter().rev().copied().collect();
    let x3 = lane.verify_rebalance(&round(&reordered), &node, &wallet).is_some() && set_id(&reordered) == carve_set;
    claim(&mut failed, "X3", x3, &format!("the carve key's members in another order are the same wallet: signed {x3}"));
    let mut bare = p.clone();
    bare.vault_parts.clear();
    let nb = Node { peg: bare, open: true };
    let x4 = (nb.peg().vault_part_row(1).is_none(), lane.verify_rebalance(&round(&carve), &nb, &wallet).is_some(), lane.part_due(&nb, 1, Some(leg), carve_set));
    claim(&mut failed, "X4", x4.0 && !x4.1 && !x4.2, &format!("no slot: no carve key {}, signed {}, proposed {}", x4.0, x4.1, x4.2));
    let x5 = lane.verify_rebalance(&round(&carve), &node, &WalletRpc { pays: "elsewhere".into() }).is_some();
    claim(&mut failed, "X5", !x5, &format!("from the carve key's wallet, a set paying another address: signed {x5}"));
    let x6 = (1..=64u128).all(|n| {
        let least = (0..=n).find(|t| quorum_math::two_thirds_met(*t, n)).unwrap_or(n + 1);
        u128::from(threshold(n as usize) as u64) + least > n
    });
    claim(&mut failed, "X6", x6, "Monero's threshold(n) plus the least count two_thirds_met takes exceeds n for n = 1..64 (two thirds of one set share a member)");
    let mut locked = XmrPayoutLane { book: XmrBook { locks: BTreeMap::new() } };
    locked.book.locks.insert(leg, [9; 32]);
    let x7 = locked.part_due(&node, 1, Some(leg), carve_set);
    claim(&mut failed, "X7", !x7, &format!("a custodian holding this part's lock proposes again: {x7}"));
    println!("{failed} claims failed");
    std::process::exit(if failed > 0 { 1 } else { 0 });
}
'''

CARVE_STAND = '''
    /// absent at this revision
    fn rebalance_set_is_carve_key(_node: &Node, _from: u32, _set: &[u8; 32]) -> bool { true }
'''


def build(rev, sabotage=''):
    xp = fw.src(rev, NODE + 'xmr_payout.rs')
    xc = fw.src(rev, NODE + 'xmr_custody.rs')
    qm = fw.src(rev, NODE + 'quorum_math.rs')
    peg = fw.src(rev, NODE + 'peg.rs')
    tick = fw.method(xp, 'tick')
    i = tick.index('        let part_due = ')
    part_due = tick[i:tick.index(';\n', i) + 2]
    has = 'fn rebalance_set_is_carve_key(' in xp
    parts = {
        '//QM\n': fw.grab(qm, r'^pub const fn two_thirds_met\(.*?^}\n', 'two_thirds_met'),
        '//SETID\n': fw.top_fn(xc, 'set_id'),
        '//THRESH\n': fw.top_fn(xc, 'threshold'),
        '//PART_ROW\n': fw.method(peg, 'vault_part_row'),
        '//VERIFY\n': fw.method(xp, 'verify_rebalance'),
        '//CARVE\n': fw.method(xp, 'rebalance_set_is_carve_key') if has else CARVE_STAND,
        '//PART_DUE\n': part_due,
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
    p = fw.PIN / fw.ARCHIVES['blake3'][0]
    if hashlib.sha256(p.read_bytes()).hexdigest()[:16] != fw.ARCHIVES['blake3'][1]:
        print('the blake3 archive is not the pinned one')
        return 2
    prog = build(rev, sabotage)
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'x.rs').write_text(prog)
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', '-O', '-L', 'dependency=' + str(fw.PIN), '--extern', f'blake3={p}', 'x.rs', '-o', 'x'],
                           cwd=tmp, capture_output=True, text=True, timeout=120)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
            return 2
        r = subprocess.run(['./x'], cwd=tmp, capture_output=True, text=True, timeout=20)
        print(r.stdout, end='')
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t0) * 1000)} ms (wallet reading, destination, opening, fee, gate and consent SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
