"""A-F375: a custodian that paid a burn and restarted before the chain folded its release takes the burn in again nowhere
(lane claude-bridge, 2026-12-15).

Every coin lane's settle queues this custodian's release of the burns it paid (`Node::queue_own_release`) and forgets them. A
restart before the chain folds that release used to find each burn still owed on the chain: the block window handed it to the
intake again, and the custodian paid it a second time. Now the node keeps every release it queued in a file of its own until the
fold (`Node::release_kept`), and ONE decider says whether this custodian may still pay a burn: `Node::payout_owed_here` (owed by
the chain, and named by no release it kept). The node's keeping, its file, its load at start and its fold are run with the real
node in xmr_pinned_round.py (R2); the ether lane's intake, its `payable` and the ticket book's leg ask in leg_share_life.py
(K375). This harness runs the intakes no other harness runs, each against the REAL decider, with the same node without its kept
release as control (so each check can fail):

  G1  Bitcoin: the REAL `PayoutEvent::Obligation` arm of `absorb` (the intake of every coin's burns: a Bitcoin burn is booked
      here, another coin's handed across by `take_foreign_obligations`) books nothing and hands nothing across
  G2  Solana: the REAL `book_obligation` books nothing; the REAL `payable` refuses a leg booked before the settle (a stop between
      the node's kept save and the lane's own save leaves one)
  G3  Zcash: the same two, its own functions
  G4  Monero: the REAL `book_deposit_key` books no deposit key the custodian released (its burns' intake is R2's)

Extracted byte for byte from the revision: `Node::payout_owed_here` (a revision before A-F375 has none: its lanes read the chain's
owed book, `PegLedger::release_pending`, alone), the `Obligation` arm, `SolPayoutLane::book_obligation` and `payable`,
`ZecPayoutLane::book_obligation` and `payable`, `XmrPayoutLane::book_deposit_key`, and the obligation structs they build.
SIMULATED: the peg's owed set, the node's payout-final height and time, the coin table's address kind (a `bc1q` address is
Bitcoin's), the address parsers (any non-empty text parses), the book's file and the notes beside it (no file).

    python3 -I -B paid_burn_gates.py <rev|WORK> ['old=>>new|||old2=>>new2' sabotage]
"""
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import floor_witness as fw  # noqa: E402

NODE = fw.NODE
ABSENT = '    pub fn payout_owed_here(&self, nf: &[u8; 32]) -> bool { self.peg.release_pending(nf) }\n'

PROG = r'''#![allow(dead_code, unused_variables, unused_imports)]
use std::collections::{BTreeMap, BTreeSet};
static mut FAILS: u32 = 0;
fn claim(id: &str, ok: bool, what: &str) {
    if ok { println!("PASS {id}: {what}"); } else { println!("FAIL {id}: {what}"); unsafe { FAILS += 1 }; }
}
pub mod peg {
    #[derive(Default)]
    pub struct PegLedger { pub pending: std::collections::BTreeSet<[u8; 32]> }
    impl PegLedger { pub fn release_pending(&self, nf: &[u8; 32]) -> bool { self.pending.contains(nf) } }
}
pub mod node {
    #[derive(Default)]
    pub struct Node {
        pub peg: crate::peg::PegLedger,
        pub release_kept: Vec<(u32, [u8; 32], Vec<[u8; 32]>, Vec<[u8; 32]>)>,
        pub release_kept_fold: Vec<((u32, [u8; 32]), u64)>,
        pub release_kept_unread: bool,
    }
    impl Node {
//OWED
        pub fn peg(&self) -> &crate::peg::PegLedger { &self.peg }
        /// SIMULATED: every burn here is from a payout-final block, past its pay-after
        pub fn payout_final_height(&self) -> u64 { 100 }
        pub fn payout_final_time_ms(&self) -> u64 { 1_000 }
    }
}
pub mod bridge_assets {
    #[derive(PartialEq, Eq)]
    pub enum AddressKind { NativeRest, Other }
    pub struct Asset { pub address_kind: AddressKind }
    /// SIMULATED: the coin table's kind of an address (a `bc1q` address is Bitcoin's own)
    pub fn by_address(a: &str) -> Asset { Asset { address_kind: if a.starts_with("bc1q") { AddressKind::NativeRest } else { AddressKind::Other } } }
}
pub mod sol { pub fn parse_address(s: &str) -> Option<[u8; 32]> { (!s.is_empty()).then_some([0; 32]) } }
pub mod zec_watch { pub fn key_of(s: &str) -> Option<[u8; 32]> { (!s.is_empty()).then_some([0; 32]) } }
pub mod peg_attest {
//DEPOSIT_EVENT
}
pub mod btc_payout {
    use crate::node::Node;
    use std::collections::BTreeMap;
    pub enum PayoutEvent { Obligation { usdm_nullifier: [u8; 32], release_sats: u64, redeem_to: String, burn_height: u64, pay_after: u64 } }
    #[derive(Clone, Debug)]
//BTC_OB
    #[derive(Default)]
    pub struct Book { pub obligations: BTreeMap<[u8; 32], Obligation> }
    #[derive(Default)]
    pub struct PayoutLane { pub book: Book, pub foreign: Vec<([u8; 32], Obligation, [u8; 32])> }
    impl PayoutLane {
        fn save(&self) {} // SIMULATED: no file
        /// the REAL `PayoutEvent::Obligation` arm of `absorb`, over one event
        pub fn absorb_one(&mut self, node: &mut Node, ev: PayoutEvent) {
            for ev in [ev] {
                match ev {
//BTC_ARM
                }
            }
        }
    }
}
pub mod sol_payout {
    use crate::node::Node;
    use std::collections::BTreeMap;
    #[derive(Clone, Debug)]
//SOL_OB
    #[derive(Default)]
    pub struct Book { pub obligations: BTreeMap<[u8; 32], SolObligation> }
    #[derive(Default)]
    pub struct SolPayoutLane { pub book: Book }
    impl SolPayoutLane {
//SOL_FNS
        fn note_beside_book(&mut self, _node: &Node, _nf: [u8; 32], _tag: [u8; 32]) {} // SIMULATED: no notes beside the book
        fn save(&self) {} // SIMULATED: no file
        pub fn probe_payable(&self, node: &Node, nf: &[u8; 32]) -> bool { self.payable(node, nf) }
    }
}
pub mod zec_payout {
    use crate::node::Node;
    use std::collections::BTreeMap;
    #[derive(Clone, Debug)]
//ZEC_OB
    #[derive(Default)]
    pub struct Book { pub obligations: BTreeMap<[u8; 32], ZecObligation> }
    #[derive(Default)]
    pub struct ZecPayoutLane { pub book: Book }
    impl ZecPayoutLane {
//ZEC_FNS
        fn note_beside_book(&mut self, _node: &Node, _nf: [u8; 32], _tag: [u8; 32]) {} // SIMULATED: no notes beside the book
        fn save(&self) {} // SIMULATED: no file
        pub fn probe_payable(&self, node: &Node, nf: &[u8; 32]) -> bool { self.payable(node, nf) }
    }
}
pub mod xmr_payout {
    use crate::node::Node;
    use std::collections::BTreeMap;
    #[derive(Clone, Debug)]
//XMR_OB
    #[derive(Default)]
    pub struct XmrBook { pub obligations: BTreeMap<[u8; 32], XmrObligation> }
    #[derive(Default)]
    pub struct XmrPayoutLane { pub book: XmrBook }
    impl XmrPayoutLane {
//XMR_FNS
        fn save(&self) {} // SIMULATED: no file
    }
}

const NF: [u8; 32] = [0x75; 32];
/// a custodian's node: the burn owed on its chain; `kept`: its node kept the release it queued paying the burn (read back from its
/// file at the restart: xmr_pinned_round R2 runs that with the real node)
fn node_of(kept: bool) -> node::Node {
    let mut n = node::Node::default();
    n.peg.pending.insert(NF);
    if kept {
        n.release_kept.push((7, [0x7e; 32], vec![NF], Vec::new()));
    }
    n
}
fn btc_ev(to: &str) -> btc_payout::PayoutEvent {
    btc_payout::PayoutEvent::Obligation { usdm_nullifier: NF, release_sats: 40_000, redeem_to: to.to_string(), burn_height: 1, pay_after: 0 }
}

fn main() {
    // G1: a Bitcoin burn and an ether burn (handed across) through the Bitcoin lane's intake
    let g1: Vec<(bool, bool)> = [false, true].iter().map(|&kept| {
        let mut n = node_of(kept);
        let mut lane = btc_payout::PayoutLane::default();
        lane.absorb_one(&mut n, btc_ev("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"));
        let booked = lane.book.obligations.contains_key(&NF);
        let mut other = btc_payout::PayoutLane::default();
        other.absorb_one(&mut n, btc_ev("0x9999999999999999999999999999999999999999"));
        (booked, other.foreign.iter().any(|f| f.0 == NF))
    }).collect();
    claim("G1", g1 == vec![(true, true), (false, false)], &format!("Bitcoin's intake, (Bitcoin burn booked, ether burn handed across): without the kept release {:?}, with it {:?}", g1[0], g1[1]));
    // G2 / G3: each lane's intake, and its payable over a leg booked before the settle
    let g2: Vec<(bool, bool)> = [false, true].iter().map(|&kept| {
        let n = node_of(kept);
        let mut fresh = sol_payout::SolPayoutLane::default();
        fresh.book_obligation(&n, NF, 50_000_000, "So1ana".to_string(), 1, 0, [0x5e; 32]);
        let mut held = sol_payout::SolPayoutLane::default();
        held.book_obligation(&node_of(false), NF, 50_000_000, "So1ana".to_string(), 1, 0, [0x5e; 32]);
        (fresh.book.obligations.contains_key(&NF), held.book.obligations.contains_key(&NF) && held.probe_payable(&n, &NF))
    }).collect();
    claim("G2", g2 == vec![(true, true), (false, false)], &format!("Solana, (intake booked, payable): without the kept release {:?}, with it {:?}", g2[0], g2[1]));
    let g3: Vec<(bool, bool)> = [false, true].iter().map(|&kept| {
        let n = node_of(kept);
        let mut fresh = zec_payout::ZecPayoutLane::default();
        fresh.book_obligation(&n, NF, 30_000_000, "u1zcash".to_string(), 1, 0, [0x5e; 32]);
        let mut held = zec_payout::ZecPayoutLane::default();
        held.book_obligation(&node_of(false), NF, 30_000_000, "u1zcash".to_string(), 1, 0, [0x5e; 32]);
        (fresh.book.obligations.contains_key(&NF), held.book.obligations.contains_key(&NF) && held.probe_payable(&n, &NF))
    }).collect();
    claim("G3", g3 == vec![(true, true), (false, false)], &format!("Zcash, (intake booked, payable): without the kept release {:?}, with it {:?}", g3[0], g3[1]));
    // G4: a Monero deposit's release key this custodian released (its own release kept) is not booked again
    let g4: Vec<bool> = [false, true].iter().map(|&kept| {
        let n = node_of(kept);
        let mut lane = xmr_payout::XmrPayoutLane::default();
        lane.book_deposit_key(&n, peg_attest::DepositKeyEvent { key: NF, release_atomic: 0, refund_to: String::new(), burn_height: 1 });
        lane.book.obligations.contains_key(&NF)
    }).collect();
    claim("G4", g4 == vec![true, false], &format!("Monero deposit key booked: without the kept release {}, with it {}", g4[0], g4[1]));
    let fails = unsafe { FAILS };
    println!("{fails} failed");
    std::process::exit(if fails == 0 { 0 } else { 1 });
}
'''


def struct(text, name):
    return fw.grab(text, r'^pub struct ' + name + r' \{\n.*?^\}\n', name).replace('#[serde(default)]', '')


def build(rev):
    nd, btc, sol, zec, xmr, pa = (fw.src(rev, NODE + f) for f in ('node.rs', 'btc_payout.rs', 'sol_payout.rs', 'zec_payout.rs', 'xmr_payout.rs', 'peg_attest.rs'))
    owed = fw.optional(fw.method, nd, 'payout_owed_here') or ABSENT
    arm = fw.grab(btc, r'^                PayoutEvent::Obligation \{[^\n]*\} => \{\n.*?^                \}\n', 'absorb Obligation arm')
    prog = (PROG.replace('//OWED\n', owed).replace('//BTC_ARM\n', arm).replace('//BTC_OB\n', struct(btc, 'Obligation'))
            .replace('//SOL_OB\n', struct(sol, 'SolObligation')).replace('//ZEC_OB\n', struct(zec, 'ZecObligation'))
            .replace('//XMR_OB\n', struct(xmr, 'XmrObligation')).replace('//DEPOSIT_EVENT\n', struct(pa, 'DepositKeyEvent'))
            .replace('//SOL_FNS\n', fw.method(sol, 'book_obligation') + fw.method(sol, 'payable'))
            .replace('//ZEC_FNS\n', fw.method(zec, 'book_obligation') + fw.method(zec, 'payable'))
            .replace('//XMR_FNS\n', fw.method(xmr, 'book_deposit_key')))
    return prog


def run(rev='WORK', sabotage=''):
    t = time.monotonic()
    prog = build(rev)
    for pair in filter(None, sabotage.split('|||')):
        a, b = pair.split('=>>')
        if a not in prog:
            print(f'sabotage text not found: {a!r}')
            return 2
        prog = prog.replace(a, b)
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'g.rs').write_text(prog)
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', 'g.rs', '-o', 'g'], cwd=tmp, capture_output=True, text=True, timeout=120)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:3000])
            return 2
        r = subprocess.run(['./g'], cwd=tmp, capture_output=True, text=True, timeout=20)
        print(r.stdout, end='')
        code = r.returncode
    print(f'Isolated only {rev[:12]} exit {code} {int((time.monotonic() - t) * 1000)} ms (peg owed set, node finality, coin table, address parsers and book files SIMULATED)')
    return code


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
