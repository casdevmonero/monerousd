#!/usr/bin/env python3
"""A-F360 (lane claude-bridge, 2026-12-15) — isolated proof that no custodian signs both a move and the cancel of one rebalance part.

Before: a custodian signed its vault's part cancel once the window had passed and none of its own coin lanes held a move. But no
lane checked the time before giving a fresh move signature. A consent that arrived after some custodians had signed the cancel
drew their move signatures too, and both statements could reach two thirds. The move paid the part's coins to the receiving vault
while the cancel gave the giving vault's ledger the same coins back.

After: `Node::rebalance_move_open` is the one decider. A fresh move signature is given only from the carve's tick until
`opened_tick + ⌈window/2⌉`; the cancel comes only after the whole window. Every lane reads it where it signs fresh. The Ether lane's
`co_sign` and its hold of a seen round are proven in scratchpad/net/eth_handover_life.py (ER11, ER12, sabotages SG1–SG5).

Extracted from the revision, byte for byte: node/rebalance_lane.rs `rebalance_move_open` and the cancel's time test inside
`own_rebalance_sigs`. From btc_payout.rs: `verify_rebalance_move` up to its read of the receiving vault's consent, and
`propose_rebalance_move`'s stop test. From xmr_payout.rs: `verify_rebalance` up to the same read, and the poll's `part_due`.
SIMULATED: the chain's slot, tick and window, the consent read (it records being asked), the leg id, the part's opening, the lanes'
locks and slots.

Claims (windows 1, 2, 3, 100 and 101 ticks; a part opened at tick 40):
  G1  the move is open from the carve's tick through opened + ⌈W/2⌉ − 1 and closed from opened + ⌈W/2⌉ on; with no part at rest,
      never
  G2  at no tick from 0 to 3W is the move open while the cancel's time test (own_rebalance_sigs) passes: no custodian has both
      to sign at one tick, and the cancel never comes before the move closes
  G3  Bitcoin `verify_rebalance_move`: with the move closed it refuses before reading the receiving vault's consent; open, it reads it
  G4  Monero `verify_rebalance`: the same
  G5  the proposers: Bitcoin's `propose_rebalance_move` stops and Monero's `part_due` is false with the move closed; open (and
      otherwise due) they go on
  G6  a late consent: at the first tick the cancel's test passes, the Bitcoin and Monero verifiers and both proposers refuse the move

    python3 -I -B rebalance_move_gate.py <rev|WORK> ['old=>>new' sabotages, '|||' between]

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
from floor_witness import grab, method, src  # noqa: E402

NODE = 'monerousd-node-zkdag/src/'

PRELUDE = r'''
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
use std::cell::Cell;
use std::collections::BTreeMap;
pub mod peg {
    #[derive(Clone)]
    pub struct VaultPart { pub into: u32, pub opened_tick: u64 }
    #[derive(Clone)]
    pub struct VaultKeyRow { pub since_tick: u64 }
    /// SIMULATED chain row: the part at rest out of vault 1, if any
    pub struct PegLedger { pub part: Option<VaultPart> }
    impl PegLedger {
        pub fn vault_part(&self, from: u32) -> Option<&VaultPart> { if from == 1 { self.part.as_ref() } else { None } }
        /// SIMULATED (A-F362, read by the gate where it exists): the vault's key is the one current at the carve
        pub fn vault_part_row(&self, from: u32) -> Option<&VaultKeyRow> { self.vault_part(from).map(|_| &CARVE_KEY) }
        pub fn vault_key_current(&self, _vault: u32) -> Option<&VaultKeyRow> { Some(&CARVE_KEY) }
    }
    pub static CARVE_KEY: VaultKeyRow = VaultKeyRow { since_tick: 7 };
}
use peg::{PegLedger, VaultKeyRow, VaultPart};
/// SIMULATED node: the chain's slot, tick and window; whether the receiving vault consented; each read of the consent counted
pub struct Node { pub peg: PegLedger, pub tick: u64, pub window: u64, pub consented: bool, pub asked: Cell<u32> }
impl Node {
    pub fn custodian_id(&self) -> Option<[u8; 32]> { Some([1; 32]) }
    pub fn vault_here(&self) -> u32 { 1 }
    pub fn chain_tick(&self) -> u64 { self.tick }
    pub fn vault_key_window_ticks(&self) -> u64 { self.window.max(1) }
    /// SIMULATED: the consent read; it records being asked (what the gate must come before)
    pub fn rebalance_send_key(&self, _from: u32) -> Option<VaultKeyRow> {
        self.asked.set(self.asked.get() + 1);
        self.consented.then_some(VaultKeyRow { since_tick: 7 })
    }
//GATE
//CANCEL
}
pub struct Plan;
pub struct BtcSource;
pub struct PayoutProposal { pub decoys: Vec<u8>, pub inputs: Vec<u8>, pub legs: Vec<[u8; 32]> }
pub struct BtcProposal { pub legs: Vec<[u8; 32]> }
pub struct BtcSlot { pub proposal: BtcProposal }
pub struct BtcBook { pub locks: BTreeMap<[u8; 32], ()> }
pub struct PayoutLane { pub book: BtcBook, pub slots: BTreeMap<[u8; 32], BtcSlot> }
const LEG: [u8; 32] = [0x1e; 32];
impl PayoutLane {
    fn rebalance_leg_id(_node: &Node, from: u32) -> Option<[u8; 32]> { (from == 1).then_some(LEG) }
//BTC_VERIFY
//BTC_STOP
}
pub struct PayoutMsg { pub legs: Vec<[u8; 32]>, pub set_id: [u8; 32] }
pub struct WalletRpc;
pub struct XmrBook { pub locks: BTreeMap<[u8; 32], [u8; 32]> }
pub struct XmrPayoutLane { pub book: XmrBook }
impl XmrPayoutLane {
    fn rebalance_atomic(_node: &Node, _from: u32) -> Option<u64> { Some(9) }
    /// SIMULATED (A-F362 Monero, read where it exists): the round's wallet is the carve key's (proven in xmr_part_set.py)
    fn rebalance_set_is_carve_key(_node: &Node, _from: u32, _set: &[u8; 32]) -> bool { true }
//XMR_VERIFY
//XMR_DUE
}

static mut FAILS: u32 = 0;
fn claim(id: &str, ok: bool, what: &str) {
    if !ok { unsafe { FAILS += 1 } }
    println!("{} {id}: {what}", if ok { "PASS" } else { "FAIL" });
}
fn node(window: u64, tick: u64, part: bool) -> Node {
    Node { peg: PegLedger { part: part.then_some(VaultPart { into: 2, opened_tick: OPENED }) }, tick, window, consented: true, asked: Cell::new(0) }
}
const OPENED: u64 = 40;
const WINDOWS: [u64; 5] = [1, 2, 3, 100, 101];
fn btc() -> PayoutLane { PayoutLane { book: BtcBook { locks: BTreeMap::new() }, slots: BTreeMap::new() } }
fn xmr() -> XmrPayoutLane { XmrPayoutLane { book: XmrBook { locks: BTreeMap::new() } } }
/// did the verifier read the consent (the gate let it through), and did it pass its prefix?
fn btc_reads(n: &Node) -> (bool, bool) {
    n.asked.set(0);
    let p = PayoutProposal { decoys: Vec::new(), inputs: vec![1], legs: vec![LEG] };
    let ok = btc().verify_rebalance_move(&p, n, &BtcSource).is_some();
    (n.asked.get() > 0, ok)
}
fn xmr_reads(n: &Node) -> (bool, bool) {
    n.asked.set(0);
    let m = PayoutMsg { legs: vec![LEG], set_id: [0; 32] };
    let ok = xmr().verify_rebalance(&m, n, &WalletRpc).is_some();
    (n.asked.get() > 0, ok)
}

fn main() {
    // G1
    let mut bad1 = Vec::new();
    for w in WINDOWS {
        let half = w.div_ceil(2);
        for t in 0..OPENED + 3 * w {
            let want = t < OPENED + half;
            if node(w, t, true).rebalance_move_open(1) != want || node(w, t, false).rebalance_move_open(1) {
                bad1.push((w, t));
            }
        }
    }
    claim("G1", bad1.is_empty(), &format!("open from the carve through opened + ⌈W/2⌉ − 1, closed from opened + ⌈W/2⌉, never with no part (wrong at (window, tick) {:?})", &bad1[..bad1.len().min(6)]));
    // G2
    let (mut both, mut early) = (Vec::new(), Vec::new());
    for w in WINDOWS {
        let close = (0..OPENED + 3 * w).find(|t| !node(w, *t, true).rebalance_move_open(1)).unwrap_or(u64::MAX);
        for t in 0..OPENED + 3 * w {
            let n = node(w, t, true);
            let cancel = n.cancel_due(n.peg.vault_part(1).unwrap(), t);
            if cancel && n.rebalance_move_open(1) {
                both.push((w, t));
            }
            if cancel && t < close {
                early.push((w, t));
            }
        }
    }
    claim("G2", both.is_empty() && early.is_empty(), &format!("no tick has the move open while the cancel's time test passes (both at {:?}); the cancel never comes before the move closes (early at {:?})", &both[..both.len().min(6)], &early[..early.len().min(6)]));
    // G3, G4: just inside and just past the gate, window 100 (closes at 90)
    let (inside, past) = (node(100, 89, true), node(100, 90, true));
    let (bi, bp) = (btc_reads(&inside), btc_reads(&past));
    claim("G3", bi == (true, true) && bp == (false, false), &format!("Bitcoin verify_rebalance_move: at tick 89 it reads the consent and passes ({bi:?}); at tick 90 it refuses before reading it ({bp:?})"));
    let (xi, xp) = (xmr_reads(&inside), xmr_reads(&past));
    claim("G4", xi == (true, true) && xp == (false, false), &format!("Monero verify_rebalance: at tick 89 it reads the consent and passes ({xi:?}); at tick 90 it refuses before reading it ({xp:?})"));
    // G5
    let (bs_in, bs_past) = (btc().propose_stops(&inside, LEG, 1), btc().propose_stops(&past, LEG, 1));
    let (xd_in, xd_past) = (xmr().part_due(&inside, Some(LEG), 1), xmr().part_due(&past, Some(LEG), 1));
    claim("G5", !bs_in && bs_past && xd_in && !xd_past, &format!("the proposers: Bitcoin's stops at tick 90 ({bs_past}), not at 89 ({bs_in}); Monero's part is due at 89 ({xd_in}), not at 90 ({xd_past})"));
    // G6
    let mut late = Vec::new();
    for w in WINDOWS {
        let Some(t) = (0..OPENED + 3 * w).find(|t| { let n = node(w, *t, true); n.cancel_due(n.peg.vault_part(1).unwrap(), *t) }) else { late.push((w, 0, "no cancel tick")); continue };
        let n = node(w, t, true);
        if btc_reads(&n).1 || xmr_reads(&n).1 || !btc().propose_stops(&n, LEG, 1) || xmr().part_due(&n, Some(LEG), 1) {
            late.push((w, t, "a lane moves"));
        }
    }
    claim("G6", late.is_empty(), &format!("a consent arriving at the cancel's first tick draws no move from either verifier or proposer (wrong at {late:?})"));
    let fails = unsafe { FAILS };
    println!("{fails} failed");
    std::process::exit(if fails == 0 { 0 } else { 1 });
}
'''

# a revision before the decider: nothing gates a move (the lanes' own code shows it; the stand-in only lets them compile)
GATE_NONE = '    pub fn rebalance_move_open(&self, _from: u32) -> bool { true }\n'


def prefix_to_consent(text, name, tail):
    """the method up to and including its read of the receiving vault's consent, then `tail` (the rest of the body is not the subject)"""
    body = method(text, name)
    m = re.search(r'^        let [^\n]*node\.rebalance_send_key\(from\)[^\n]*else \{\n.*?^        \};\n', body, re.M | re.S)
    if not m:
        raise SystemExit(f'no consent read in {name}')
    return re.sub(r'^    fn ', '    pub fn ', body[:m.end()], count=1) + tail


def build(rev, sabotage=''):
    lane, btc, xmr = src(rev, NODE + 'node/rebalance_lane.rs'), src(rev, NODE + 'btc_payout.rs'), src(rev, NODE + 'xmr_payout.rs')
    gate = method(lane, 'rebalance_move_open') if 'pub fn rebalance_move_open(' in lane else GATE_NONE
    sigs = method(lane, 'own_rebalance_sigs')
    cond = re.search(r'if (tick >= slot\.opened_tick[^{]*?) && !moved\(here\) \{', sigs)
    if not cond:
        raise SystemExit('no cancel time test in own_rebalance_sigs')
    cancel = f'    pub fn cancel_due(&self, slot: &VaultPart, tick: u64) -> bool {{ {cond.group(1)} }}\n'
    stop = re.search(r'        (?:// [^\n]*\n        )*if (self\.book\.locks\.contains_key\(&id\) \|\|[^{]*?) \{\n            return out;', method(btc, 'propose_rebalance_move'))
    if not stop:
        raise SystemExit('no stop test in propose_rebalance_move')
    btc_stop = f'    pub fn propose_stops(&self, node: &Node, id: [u8; 32], from: u32) -> bool {{ {stop.group(1)} }}\n'
    due = re.search(r'^        let part_due = (.*?);\n', xmr, re.M | re.S)
    if not due:
        raise SystemExit('no part_due in xmr_payout.rs')
    xmr_due = f'    pub fn part_due(&self, node: &Node, part_id: Option<[u8; 32]>, here: u32) -> bool {{ let sid = [0u8; 32]; {due.group(1)} }}\n'
    prog = (PRELUDE.replace('//GATE', gate).replace('//CANCEL', cancel)
            .replace('//BTC_VERIFY', prefix_to_consent(btc, 'verify_rebalance_move', '        let _ = (key, src);\n        Some(Plan)\n    }\n'))
            .replace('//BTC_STOP', btc_stop)
            .replace('//XMR_VERIFY', prefix_to_consent(xmr, 'verify_rebalance', '        let _ = (key, part, m, rpc);\n        Some(Vec::new())\n    }\n'))
            .replace('//XMR_DUE', xmr_due))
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
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t) * 1000)} ms (slot, tick, window, consent, leg, opening, locks and slots SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
