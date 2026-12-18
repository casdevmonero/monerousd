#!/usr/bin/env python3
"""A-F365 (lane claude-bridge, 2026-12-15) — isolated proof that the proposer of a Monero part move keeps the part's lock when its
own proposal goes stale.

A rebalance part's cancel counts two thirds of the carve key's members holding no lock of a move (peg.rs `check_vault_cancel`,
`row_two_thirds`). Every member that verifies a Monero set locks its legs; the member that brings it to k signatures submits it at
once, and the proposer learns that only from that member's broadcast. `XmrPayoutLane::tick`'s stale rebuild drops an own proposal
still short of k and not submitted after XMR_PROPOSAL_REBUILD_POLLS polls, and it released every leg's lock, the part's included. A
Monero set never expires, so a lost broadcast left the proposer free of a lock over a move that landed: it could then sign the
cancel, and build a second set for the same part. The fix keeps the part's lock (the slot still goes); it leaves when the part's
slot closes, by the prune every member's lock leaves by.

Extracted from the revision, byte for byte: xmr_payout.rs `tick`'s stale rebuild (from its wait, `let k = threshold(` before
A-F370 and `let wait = Self::rebuild_wait_ms(` after, to the end of its `for id in stale` loop), `complete` and `rebuild_wait_ms`
where the revision has them, the lock term of `tick`'s part_due, `tick`'s lock prune (`self.book.locks.retain(`),
`rebalance_signed`, `XMR_PROPOSAL_REBUILD_POLLS`, `XMR_SKIP_MS`; xmr_custody.rs `threshold`; quorum_math.rs `two_thirds_met`.
SIMULATED: the poll interval, the part's leg id (one fixed id while the slot is open, none once it closed), the wallet, the mesh
(a lost message is a message not delivered), and the cancel's slot measure (equal bonds, so it equals the member count).

Claims:
  M1 a stale own proposal of burn legs is dropped and its lock stays (A-F366 replaced the old control, which asserted the
     release: the round is built again under the same id from its pinned outputs, tools/net/xmr_pinned_round.py)
  M2 a stale own part proposal is dropped and its proposer still holds the part's lock (it has signed a move)
  M3 three members, P proposes, A completes and submits (its broadcast to P lost), B never sees the set: after P's stale rebuild
     the cancel does not reach two thirds while the move P and A signed lands
  M4 the same three: P proposes no second set of the part while the first may land (part_due's lock term)
  M5 four members, the move signed by P, A and B (B submits, P never hears): with A dishonest and signing the cancel anyway, the
     cancel still does not reach two thirds (one fault tolerated, as two thirds on each side promise)
  M6 for n = 1..64 members: while the k = threshold(n) signers of a move keep their locks, the members left (n - k) never meet two
     thirds
  M7 control: a part proposal younger than the rebuild wait keeps its slot and lock
  M8 the part's lock leaves once the part's slot closed (the prune), and stays while it is open

    python3 -I -B xmr_stale_part.py <rev|WORK> ['old=>>new' sabotages, '|||' between]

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

PRELUDE = r'''
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
use std::collections::BTreeMap;
pub mod quorum_math {
//QM
}
use quorum_math::two_thirds_met;
//THRESH
//POLLS
const XMR_PAYOUT_POLL_MS: u64 = 5_000; // SIMULATED
//SKIP

pub struct Peg;
impl Peg {
    pub fn release_pending(&self, _nf: &[u8; 32]) -> bool { false }
}
pub struct Node { pub part: Option<[u8; 32]> }
impl Node {
    pub fn peg(&self) -> Peg { Peg }
}
pub struct Msg { pub submitted: bool, pub signers: Vec<[u8; 32]>, pub legs: Vec<[u8; 32]>, pub txids: Vec<String> }
pub type PayoutMsg = Msg;
//COMPLETE
pub struct Slot { pub msg: Msg, pub born_ms: u64 }
#[derive(Default)]
pub struct Book { pub locks: BTreeMap<[u8; 32], [u8; 32]>, pub obligations: BTreeMap<[u8; 32], ()> }
#[derive(Default)]
pub struct XmrPayoutLane { pub slots: BTreeMap<[u8; 32], Slot>, pub book: Book }

impl XmrPayoutLane {
    /// SIMULATED: the part's one leg id while its slot is open (the real one hashes the slot's coin seed)
    pub fn rebalance_leg_id(node: &Node, _from: u32) -> Option<[u8; 32]> { node.part }
//SIGNED
    fn save(&self) {}
//WAITFN
    pub fn stale_pass(&mut self, node: &Node, members: &[[u8; 32]], me: [u8; 32], now_ms: u64) {
        let part_id = Self::rebalance_leg_id(node, 0);
        let k = threshold(members.len()) as usize;
//STALE
    }
    pub fn lock_term(&self, part_id: Option<[u8; 32]>) -> bool {
//LOCK_TERM
    }
    pub fn prune(&mut self, node: &Node) {
        let part_id = Self::rebalance_leg_id(node, 0);
        let owed = &self.book.obligations;
        let sweep_leg = [0xEEu8; 32];
        let sweeping = false;
//PRUNE
    }
}

static mut FAILS: u32 = 0;
fn claim(id: &str, ok: bool, what: &str) {
    println!("{} {id}: {what}", if ok { "PASS" } else { "FAIL" });
    if !ok {
        unsafe { FAILS += 1 };
    }
}
fn m(b: u8) -> [u8; 32] { [b; 32] }
/// the revision's rebuild wait for n members
fn rebuild_wait(n: usize) -> u64 {
//WAITTOP
}

fn proposal(lane: &mut XmrPayoutLane, id: [u8; 32], leg: [u8; 32], signers: Vec<[u8; 32]>, submitted: bool, born: u64) {
    lane.slots.insert(id, Slot { msg: Msg { submitted, signers, legs: vec![leg], txids: Vec::new() }, born_ms: born });
    lane.book.locks.insert(leg, id);
}

fn main() {
    let wait = rebuild_wait(3);
    let part = m(0x50);
    let open = Node { part: Some(part) };
    let (p, a, b, c) = (m(1), m(2), m(3), m(4));
    let set1 = m(0x61);

    // M1
    let burn = m(0x70);
    let mut l = XmrPayoutLane::default();
    proposal(&mut l, m(0x71), burn, vec![p], false, 0);
    l.stale_pass(&open, &[p, a, b], p, wait);
    claim("M1", l.slots.is_empty() && l.book.locks.contains_key(&burn), &format!("a stale own payout proposal is dropped ({} slots left) and its burn's lock stays ({})", l.slots.len(), l.book.locks.contains_key(&burn)));

    // M2
    let mut l = XmrPayoutLane::default();
    proposal(&mut l, set1, part, vec![p], false, 0);
    l.stale_pass(&open, &[p, a, b], p, wait);
    claim("M2", l.slots.is_empty() && l.rebalance_signed(&open, 0), &format!("a stale own part proposal is dropped ({} slots left) and its proposer still holds the part's lock ({})", l.slots.len(), l.rebalance_signed(&open, 0)));

    // M3 + M4: n = 3
    let members = [p, a, b];
    let k3 = threshold(members.len()) as usize;
    let mut lp = XmrPayoutLane::default();
    proposal(&mut lp, set1, part, vec![p], false, 0);
    let mut la = XmrPayoutLane::default();
    proposal(&mut la, set1, part, vec![p, a], true, 1);
    let lb = XmrPayoutLane::default();
    lp.stale_pass(&open, &members, p, wait);
    let landed = la.slots.get(&set1).is_some_and(|s| s.msg.submitted && s.msg.signers.len() >= k3);
    let free3 = [&lp, &la, &lb].iter().filter(|x| !x.rebalance_signed(&open, 0)).count() as u128;
    let cancel3 = two_thirds_met(free3, members.len() as u128);
    claim("M3", landed && !cancel3, &format!("n=3 (k={k3}): the move P and A signed landed ({landed}); after P's stale rebuild {free3} of 3 members hold no lock, so the cancel reaches two thirds: {cancel3}"));
    let second = lp.lock_term(Some(part));
    let with_b = 1 + u128::from(!lb.rebalance_signed(&open, 0));
    claim("M4", !second, &format!("P builds a second set of the part while the first may land: {second} (P and B, holding no lock, would reach {with_b} of k={k3})"));

    // M5: n = 4, A dishonest
    let members4 = [p, a, b, c];
    let k4 = threshold(members4.len()) as usize;
    let mut lp = XmrPayoutLane::default();
    proposal(&mut lp, set1, part, vec![p], false, 0);
    let mut lb4 = XmrPayoutLane::default();
    proposal(&mut lb4, set1, part, vec![p, a, b], true, 2);
    let lc = XmrPayoutLane::default();
    lp.stale_pass(&open, &members4, p, rebuild_wait(4));
    let landed4 = lb4.slots.get(&set1).is_some_and(|s| s.msg.submitted && s.msg.signers.len() >= k4);
    let honest_free = [&lp, &lb4, &lc].iter().filter(|x| !x.rebalance_signed(&open, 0)).count() as u128;
    let cancel4 = two_thirds_met(honest_free + 1, members4.len() as u128);
    claim("M5", landed4 && !cancel4, &format!("n=4 (k={k4}): the move P, A and B signed landed ({landed4}); with A dishonest beside the {honest_free} honest members holding no lock, the cancel reaches two thirds: {cancel4}"));

    // M6
    let mut bad = Vec::new();
    for n in 1..=64usize {
        let k = threshold(n) as usize;
        if two_thirds_met((n - k) as u128, n as u128) {
            bad.push(n);
        }
    }
    claim("M6", bad.is_empty(), &format!("for n = 1..64, the n - threshold(n) members a move's signers leave never meet two thirds (counterexamples {bad:?})"));

    // M7
    let mut l = XmrPayoutLane::default();
    proposal(&mut l, set1, part, vec![p], false, 0);
    l.stale_pass(&open, &[p, a, b], p, wait - 1);
    claim("M7", l.slots.len() == 1 && l.rebalance_signed(&open, 0), &format!("control: a part proposal one ms short of the rebuild wait keeps its slot ({}) and lock ({})", l.slots.len(), l.rebalance_signed(&open, 0)));

    // M8
    let mut l = XmrPayoutLane::default();
    l.book.locks.insert(part, set1);
    l.prune(&open);
    let kept_open = l.book.locks.contains_key(&part);
    l.prune(&Node { part: None });
    let left_closed = !l.book.locks.contains_key(&part);
    claim("M8", kept_open && left_closed, &format!("the part's lock stays while its slot is open ({kept_open}) and leaves once it closed ({left_closed})"));

    let fails = unsafe { FAILS };
    println!("{fails} failed");
    std::process::exit(if fails == 0 { 0 } else { 1 });
}
'''


def build(rev, sabotage=''):
    xp = fw.src(rev, NODE + 'xmr_payout.rs')
    xc = fw.src(rev, NODE + 'xmr_custody.rs')
    qm = fw.src(rev, NODE + 'quorum_math.rs')
    tick = fw.method(xp, 'tick')
    stale = fw.grab(tick, r'^        let (?:k = threshold\(members\.len\(\)\) as usize|wait = Self::rebuild_wait_ms\(members\.len\(\), k\));\n        let stale: .*?^        for id in stale \{\n.*?^        \}\n', 'stale rebuild')
    waits = fw.optional(fw.method, xp, 'rebuild_wait_ms')
    i = tick.index('        let part_due = ')
    term = re.match(r'        let part_due = (part_id\.is_some_and\(\|id\| !self\.book\.locks\.contains_key\(&id\)\)) &&', tick[i:])
    if not term:
        raise SystemExit("part_due's lock term not found")
    j = tick.index('        self.book.locks.retain(|nf, _| owed.contains_key(nf)')
    prune = tick[j:tick.index(';\n', j) + 2]
    polls = fw.grab(xp, r'^(?:pub )?const XMR_PROPOSAL_REBUILD_POLLS: u64 = .*?;\n', 'XMR_PROPOSAL_REBUILD_POLLS')
    parts = {
        '//QM\n': fw.grab(qm, r'^pub const fn two_thirds_met\(.*?^}\n', 'two_thirds_met'),
        '//THRESH\n': fw.top_fn(xc, 'threshold'),
        '//POLLS\n': polls,
        '//SIGNED\n': fw.method(xp, 'rebalance_signed'),
        '//STALE\n': stale,
        '//SKIP\n': fw.optional(fw.grab, xp, r'^const XMR_SKIP_MS: u64 = .*?;\n', 'XMR_SKIP_MS'),
        '//COMPLETE\n': fw.optional(fw.top_fn, xp, 'complete'),
        '//WAITFN\n': waits,
        '//WAITTOP\n': ('    XmrPayoutLane::rebuild_wait_ms(n, threshold(n) as usize)\n' if waits else '    XMR_PROPOSAL_REBUILD_POLLS * XMR_PAYOUT_POLL_MS\n'),
        '//LOCK_TERM\n': '        ' + term.group(1) + '\n',
        '//PRUNE\n': prune,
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
    prog = build(rev, sabotage)
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'x.rs').write_text(prog)
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', '-O', 'x.rs', '-o', 'x'], cwd=tmp, capture_output=True, text=True, timeout=120)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
            return 2
        r = subprocess.run(['./x'], cwd=tmp, capture_output=True, text=True, timeout=20)
        print(r.stdout, end='')
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t0) * 1000)} ms (poll interval, leg id, wallet, mesh and slot measure SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
