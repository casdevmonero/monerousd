#!/usr/bin/env python3
"""A-F359 (lane claude-bridge, 2026-12-15) — isolated proof that a rebalance carve takes a leg only of a coin whose lanes move a
part and see it arrive, and that a receiving vault's room counts every bridge slot.

Before: since USDM-ANY-COIN put the Ether, SOL and Zcash USDm ledgers among the bridge slots, `Node::rebalance_carve_due` took a leg
for each of them, while only the Bitcoin and Monero lanes move or see a part (node_runtime.rs's `arrived` answered false for every
other ledger and `moved` read Bitcoin and Monero). A part with a Bitcoin and an Ether leg was never taken (the Ether never arrives)
and never cancelled (its Bitcoin moved): the slot held forever. An Ether-only part was cancelled and carved again each day.
`Node::rebalance_room_for` added slots 0 and 1 only, so a receiver whose Ether minted filled its authority still consented.

Extracted from the revision, byte for byte: node/rebalance_lane.rs `rebalance_carve_due`, `rebalance_room_for`, `REBALANCE_COINS`
(A-F359); node_runtime.rs `rebalance_views` (the coin lanes' answers, over SIMULATED lanes that answer for the vaults a case names); peg.rs `rebalance_part_due`, `vault_stood`, `REBALANCE_PART_SHIFT`, the five coin ledger ids, `RESERVED_PEG_ASSET_IDS`.
SIMULATED: the custodian's openings (the blinds are zeros: the subject is which legs are carved and what room is counted), the
chain's rows (`vault_part`, `vault_parts_all`, `vault_ledger_moved`, the merge record), the receiver the rule names, the vault's
authority, and the part the receiver was handed (`rebalance_take_parts`).

Claims (BRIDGE_LEDGERS in the slot order Bitcoin, Monero, Ether, SOL, Zcash, then the three reserved; a part is an eighth):
  R1  a vault past its authority in Bitcoin and Ether: the carve takes both legs (the Ether lane moves a part since A-F359's
      Ether move)
  R2  a vault past its authority in Zcash alone: the Zcash leg (the Zcash lane moves a part since A-F359 v4); in SOL alone: the
      SOL leg (the SOL lane moves a part since A-F359 v3)
  R3  a vault past its authority in Bitcoin, Monero, SOL and Zcash: the carve takes all four legs
  R4  a vault inside its authority carves nothing; a vault with a part at rest carves nothing
  R5  a receiver whose Ether minted fills its authority has no room for a Bitcoin part
  R6  room counts every slot exactly: the receiver's minted plus the part at its authority has room, one more atom has none
  R7  the room the part's own reserved or unknown kind cannot add: only bridge ledgers' parts count
  R8  the runtime's coin answers (node_runtime.rs `rebalance_views`): every coin of REBALANCE_COINS has an arm, its arrival is
      answered by its OWN lane alone, a signed move by any lane counts, and none signed counts none; every bridge coin is among
      them (A-F359 v4: Zcash too), and a reserved ledger arrives nowhere

    python3 -I -B rebalance_coins_room.py <rev|WORK> ['old=>>new' sabotages, '|||' between]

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
#![allow(dead_code, unused_imports, unused_variables)]
pub mod spend_frontier { pub type Digest4 = [u64; 4]; }
pub mod peg {
    use crate::spend_frontier::Digest4;
//IDS
    pub const BRIDGE_SLOTS: usize = 8;
    // the slot order of `bridge_ledgers_of_table`: every coin's USDm ledger in COINS order, then the reserved slots
    pub const BRIDGE_LEDGERS: [u32; BRIDGE_SLOTS] = [NATIVE_PEG_ASSET_ID, XMR_PEG_ASSET_ID, ETH_PEG_ASSET_ID, SOL_PEG_ASSET_ID, ZEC_PEG_ASSET_ID,
        RESERVED_PEG_ASSET_IDS[0], RESERVED_PEG_ASSET_IDS[1], RESERVED_PEG_ASSET_IDS[2]];
    pub type LedgerOpening = (u128, Digest4, u128, Digest4);
    pub type CoverOpenings = [LedgerOpening; BRIDGE_SLOTS];
    #[derive(Clone)]
    pub struct PartLeg { pub asset: u32, pub part: (Digest4, Digest4) }
    #[derive(Clone)]
    pub struct VaultPart { pub into: u32, pub legs: Vec<PartLeg> }
    /// SIMULATED chain rows: the part at rest out of each vault, which ledgers moved from genesis, the authority
    pub struct PegLedger { pub parts: Vec<(u32, VaultPart)>, pub moved: Vec<u32>, pub authority: Option<u128> }
    impl PegLedger {
//PEG
        pub fn vault_part(&self, from: u32) -> Option<&VaultPart> { self.parts.iter().find(|(f, _)| *f == from).map(|(_, p)| p) }
        pub fn vault_parts_all(&self) -> impl Iterator<Item = (u32, &VaultPart)> { self.parts.iter().map(|(f, p)| (*f, p)) }
        pub fn vault_ledger_moved(&self, _vault: u32, asset: u32) -> bool { self.moved.contains(&asset) }
        pub fn vault_authority_usdm(&self, _forfeit: u128) -> Option<u128> { self.authority }
    }
}
use peg::{BRIDGE_LEDGERS, LedgerOpening, PegLedger};
//COINS
pub mod node { pub use crate::Node; }
/// SIMULATED coin lanes: the vaults whose part each saw arrive and whose part each signed a move of
macro_rules! lane { ($m:ident, $t:ident) => { pub mod $m {
    #[derive(Default)]
    pub struct $t { pub arrived: Vec<u32>, pub signed: Vec<u32> }
    impl $t {
        pub fn rebalance_arrived(&self, _n: &crate::Node, from: u32) -> bool { self.arrived.contains(&from) }
        pub fn rebalance_signed(&self, _n: &crate::Node, from: u32) -> bool { self.signed.contains(&from) }
    }
} } }
lane!(btc_payout, PayoutLane);
lane!(xmr_payout, XmrPayoutLane);
lane!(eth_payout, EthPayoutLane);
lane!(sol_payout, SolPayoutLane);
lane!(zec_payout, ZecPayoutLane);
//VIEWS
pub struct Validators;
impl Validators { pub fn vault(&self, _v: u32) -> Option<((), u128)> { Some(((), 7)) } }
/// SIMULATED node: its openings of each bridge slot, its seat, the chain's rows, the receiver the rule names, the part it holds
pub struct Node { pub peg: PegLedger, pub validators: Validators, pub open: peg::CoverOpenings, pub here: u32, pub into: Option<u32>, pub merging: Option<(u32, u32)>, pub held: Vec<(u32, u128)> }
impl Node {
    pub fn custodian_id(&self) -> Option<[u8; 32]> { Some([1; 32]) }
    pub fn vault_here(&self) -> u32 { self.here }
    pub fn vault_merge_due(&self) -> Option<(u32, u32)> { self.merging }
    pub fn fresh_bridge_openings(&self) -> Option<peg::CoverOpenings> { Some(self.open) }
    pub fn rebalance_receiver_for(&self, _from: u32) -> Option<u32> { self.into }
    /// SIMULATED: the part this custodian was handed of vault `from`'s slot, per leg (its minted word; the reserve word a tenth)
    fn rebalance_take_parts(&self, _from: u32) -> Option<Vec<(u32, LedgerOpening, LedgerOpening)>> {
        Some(self.held.iter().map(|(a, m)| (*a, (0, [0; 4], 0, [0; 4]), (*m / 10, [0; 4], *m, [0; 4]))).collect())
    }
//SPLICED
}

fn opening(coins: u128, minted: u128) -> LedgerOpening { (coins, [0; 4], minted, [0; 4]) }
fn opens(minted: &[(u32, u128)]) -> peg::CoverOpenings {
    let mut o: peg::CoverOpenings = [opening(0, 0); peg::BRIDGE_SLOTS];
    for (a, m) in minted {
        let i = BRIDGE_LEDGERS.iter().position(|x| x == a).unwrap();
        o[i] = opening(*m * 2, *m);
    }
    o
}
fn giver(minted: &[(u32, u128)], authority: u128) -> Node {
    Node { peg: PegLedger { parts: Vec::new(), moved: minted.iter().map(|(a, _)| *a).collect(), authority: Some(authority) }, validators: Validators,
           open: opens(minted), here: 1, into: Some(2), merging: None, held: Vec::new() }
}
fn kinds(n: &Node) -> Option<Vec<u32>> { n.rebalance_carve_due().map(|(_, _, legs)| legs.iter().map(|(a, _, _)| *a).collect()) }
fn receiver(minted: &[(u32, u128)], authority: u128, held: &[(u32, u128)]) -> Node {
    let slot = peg::VaultPart { into: 2, legs: held.iter().map(|(a, _)| peg::PartLeg { asset: *a, part: ([0; 4], [0; 4]) }).collect() };
    Node { peg: PegLedger { parts: vec![(1, slot)], moved: Vec::new(), authority: Some(authority) }, validators: Validators,
           open: opens(minted), here: 2, into: None, merging: None, held: held.to_vec() }
}

static mut FAILS: u32 = 0;
fn claim(id: &str, ok: bool, what: &str) {
    if !ok { unsafe { FAILS += 1 } }
    println!("{} {id}: {what}", if ok { "PASS" } else { "FAIL" });
}

fn main() {
    use peg::*;
    let (btc, xmr, eth, sol, zec) = (NATIVE_PEG_ASSET_ID, XMR_PEG_ASSET_ID, ETH_PEG_ASSET_ID, SOL_PEG_ASSET_ID, ZEC_PEG_ASSET_ID);
    let r1 = kinds(&giver(&[(btc, 800), (eth, 800)], 1_000));
    claim("R1", r1 == Some(vec![btc, eth]), &format!("past its authority in Bitcoin and Ether, the carve takes both legs: the Ether lane moves a part (legs {r1:?})"));
    let r2 = kinds(&giver(&[(zec, 1_600)], 1_000));
    let r2s = kinds(&giver(&[(sol, 1_600)], 1_000));
    claim("R2", r2 == Some(vec![zec]) && r2s == Some(vec![sol]), &format!("past its authority in Zcash alone, the Zcash leg: the Zcash lane moves a part (legs {r2:?}); in SOL alone, the SOL leg: the SOL lane moves a part (legs {r2s:?})"));
    let r3 = kinds(&giver(&[(btc, 400), (xmr, 400), (sol, 400), (zec, 400)], 1_000));
    claim("R3", r3 == Some(vec![btc, xmr, sol, zec]), &format!("past its authority in four coins, the carve takes all four legs (legs {r3:?})"));
    let inside = kinds(&giver(&[(btc, 500), (eth, 500)], 1_000));
    let mut rest = giver(&[(btc, 800), (eth, 800)], 1_000);
    rest.peg.parts.push((1, VaultPart { into: 2, legs: Vec::new() }));
    claim("R4", inside.is_none() && kinds(&rest).is_none(), &format!("inside its authority no carve ({inside:?}); a part at rest, none ({:?})", kinds(&rest)));
    let full = receiver(&[(btc, 100), (eth, 900)], 1_000, &[(btc, 50)]);
    claim("R5", !full.rebalance_room_for(1), &format!("a receiver whose Ether minted (900) and Bitcoin (100) fill its authority (1,000) has no room for a Bitcoin part of 50 (room {})", full.rebalance_room_for(1)));
    let exact = receiver(&[(btc, 100), (eth, 400), (sol, 200), (zec, 200)], 1_000, &[(btc, 100)]);
    let over = receiver(&[(btc, 100), (eth, 400), (sol, 200), (zec, 201)], 1_000, &[(btc, 100)]);
    claim("R6", exact.rebalance_room_for(1) && !over.rebalance_room_for(1),
          &format!("room counts every slot exactly: 100 + 400 + 200 + 200 + the part 100 = 1,000 has room ({}), one Zcash atom more has none ({})", exact.rebalance_room_for(1), over.rebalance_room_for(1)));
    let odd = receiver(&[(btc, 900)], 1_000, &[(btc, 100), (77, 5_000)]);
    claim("R7", odd.rebalance_room_for(1), &format!("a leg of a kind outside the bridge ledgers adds nothing to the room asked (900 + 100 = 1,000: room {})", odd.rebalance_room_for(1)));
    // R8: each coin's own lane, by the coin it moves
    let n = giver(&[], 1_000);
    let own = |c: u32| -> Option<usize> { [btc, xmr, eth, sol, zec].iter().position(|x| *x == c) };
    let lanes = |i: Option<usize>| -> (btc_payout::PayoutLane, xmr_payout::XmrPayoutLane, eth_payout::EthPayoutLane, sol_payout::SolPayoutLane, zec_payout::ZecPayoutLane) {
        let on = |j: usize| if i == Some(j) { vec![1u32] } else { Vec::new() };
        (btc_payout::PayoutLane { arrived: on(0), signed: on(0) }, xmr_payout::XmrPayoutLane { arrived: on(1), signed: on(1) }, eth_payout::EthPayoutLane { arrived: on(2), signed: on(2) }, sol_payout::SolPayoutLane { arrived: on(3), signed: on(3) }, zec_payout::ZecPayoutLane { arrived: on(4), signed: on(4) })
    };
    let mut bad = Vec::new();
    for c in REBALANCE_COINS {
        let (b, x, e, s, z) = lanes(own(c));
        let (arrived, moved) = rebalance_views(&n, &b, &x, &e/*SOL*/);
        let others = REBALANCE_COINS.iter().filter(|o| **o != c).any(|o| arrived(1, *o));
        if own(c).is_none() || !arrived(1, c) || others || arrived(2, c) || !moved(1) || moved(2) {
            bad.push(c);
        }
    }
    let (b, x, e, s, z) = lanes(None);
    let (arrived0, moved0) = rebalance_views(&n, &b, &x, &e/*SOL*/);
    let none = !moved0(1) && REBALANCE_COINS.iter().all(|c| !arrived0(1, *c));
    let (b, x, e, s, z) = (btc_payout::PayoutLane { arrived: vec![1], signed: vec![1] }, xmr_payout::XmrPayoutLane { arrived: vec![1], signed: vec![1] }, eth_payout::EthPayoutLane { arrived: vec![1], signed: vec![1] }, sol_payout::SolPayoutLane { arrived: vec![1], signed: vec![1] }, zec_payout::ZecPayoutLane { arrived: vec![1], signed: vec![1] });
    let (arrived_all, _) = rebalance_views(&n, &b, &x, &e/*SOL*//*ZEC*/);
    let outside = [RESERVED_PEG_ASSET_IDS[0], 77].iter().any(|c| arrived_all(1, *c));
    let every = [btc, xmr, eth, sol, zec].iter().all(|c| REBALANCE_COINS.contains(c));
    claim("R8", bad.is_empty() && none && !outside && every, &format!("every coin of REBALANCE_COINS {REBALANCE_COINS:?} is answered by its own lane alone (wrong for {bad:?}); no lane signed and none saw arrive: nothing counts ({none}); a ledger no lane moves never arrives ({outside}); every bridge coin is among them, Zcash too ({every})"));
    let fails = unsafe { FAILS };
    println!("{fails} failed");
    std::process::exit(if fails == 0 { 0 } else { 1 });
}
'''


def build(rev, sabotage=''):
    lane, peg = src(rev, NODE + 'node/rebalance_lane.rs'), src(rev, NODE + 'peg.rs')
    ids = ''.join('    ' + grab(peg, r'^pub const ' + i + r': u32 = \d+;', i) + '\n'
                  for i in ('NATIVE_PEG_ASSET_ID', 'XMR_PEG_ASSET_ID', 'ETH_PEG_ASSET_ID', 'SOL_PEG_ASSET_ID', 'ZEC_PEG_ASSET_ID'))
    ids += '    ' + grab(peg, r'^pub const RESERVED_PEG_ASSET_IDS: \[u32; 3\] = \[[^\]]*\];', 'RESERVED_PEG_ASSET_IDS') + '\n'
    pegs = ('        ' + grab(peg, r'^    pub const REBALANCE_PART_SHIFT: u32 = \d+;', 'REBALANCE_PART_SHIFT').strip() + '\n'
            + method(peg, 'rebalance_part_due') + method(peg, 'vault_stood'))
    coins = grab(lane, r'^pub const REBALANCE_COINS: \[u32; \d+\] =\s*\[[^\]]*\];\n', 'REBALANCE_COINS') if 'pub const REBALANCE_COINS' in lane else ''
    if not coins:
        # a revision before A-F359: every bridge ledger is carved (the list the runtime answers is Bitcoin and Monero)
        coins = 'pub const REBALANCE_COINS: [u32; 2] = [peg::NATIVE_PEG_ASSET_ID, peg::XMR_PEG_ASSET_ID];\n'
    rt = src(rev, NODE + 'node_runtime.rs')
    m = re.search(r'^pub\(crate\) fn rebalance_views<.*?^}\n', rt, re.M | re.S)
    # a revision before the one function: the runtime's answers are closures inside its tick, not reachable here (R8 fails)
    views = m.group(0) if m else ('pub(crate) fn rebalance_views<\'a>(_n: &\'a Node, _b: &\'a btc_payout::PayoutLane, _x: &\'a xmr_payout::XmrPayoutLane, _e: &\'a eth_payout::EthPayoutLane)'
                                  ' -> (impl Fn(u32, u32) -> bool + \'a, impl Fn(u32) -> bool + \'a) { (|_: u32, _: u32| false, |_: u32| false) }\n')
    # A-F359 v3: the runtime's answers take the SOL lane where the revision's `rebalance_views` names it
    sol_arg = ', &s' if re.search(r'\bsol: &', views) else ''
    # A-F359 v4: and the Zcash lane where it names it
    zec_arg = ', &z' if re.search(r'\bzec: &', views) else ''
    prog = (PRELUDE.replace('/*SOL*//*ZEC*/', sol_arg + zec_arg).replace('/*SOL*/', sol_arg + zec_arg).replace('//IDS', ids).replace('//PEG', pegs).replace('//COINS', coins).replace('//VIEWS', views)
            .replace('//SPLICED', method(lane, 'rebalance_carve_due') + method(lane, 'rebalance_room_for')))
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
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t) * 1000)} ms (openings, chain rows, receiver rule and authority SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
