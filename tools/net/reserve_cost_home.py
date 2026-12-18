"""A-F356: a coin's foreign-move fee is booked even when the coin is held only as coin notes (lane claude-bridge, 2026-12-15).

Every coin lane judged a move's fee (BTC consolidation and rebalance, XMR sweep and rebalance, ZEC and SOL sweep and hand-over)
onto the coin's USDm ledger alone, and the cost door needs that reserve to cover the fee (and, past the coin's floor, to leave a
hundred times it). A coin ledger booked no cost at all (`reserve_cost_floor` read the USDm ledgers only). So a vault whose coin
was held as coin notes, its USDm reserve under the fee, never booked it: the evidence waited for good, the SOL and ZEC lanes kept
the replaced key's row owing that fee (so `vault_key_retire_due` never retired it), and the coin ledger went on claiming coins
the fee had spent. Now the custodian books on the USDm ledger while it takes the fee, else on the coin ledger
(`Node::reserve_cost_asset`), the fold keys both ledgers of a coin under one once-id (`PegLedger::reserve_cost_once_ledger`), and
a coin ledger's fee raises no bonders' debt (`PegLedger::reserve_cost_raises_debt`).

v3 (a coin note never pays for custody, R6): a coin ledger books a fee only out of the coins it holds above its notes
(`PegLedger::reserve_cost_keeps_par`), and no custodian signs a custody move whose fee no ledger carries that way, counting the
fees its lane has in flight (`Node::custody_move_funded`, asked by every lane: L1-L5).
v4 (Monero, one ledger, one count): a Monero rebalance's fee comes out of what is sent and the RECEIVING vault books it, so the
sender signs only on a fee the part itself carries (`Node::rebalance_fee_carried`); a sweep's fee is booked by the swept key's
own vault, beside the rebalance fees that vault received, so the sweep's gate counts those too (`SweepLane::set_rebalance_fees`,
handed in by the runtime). M1 books every fee pending on the receiving ledger, in every order, through the door model.
v5: a sweep member seated in ANOTHER vault (vaults are re-cut as custodians join) opens no ledger of the swept key's vault and
signs on the judgement of the members seated there (M4); v3 read its own vault's ledger, which refused every moved member.

Extracted byte for byte from the revision: the coin table and its two lookups, the ledger-id encoding (`vault_ledger`,
`ledger_asset`, `ledger_vault`, `ledger_asset_checked`, the custody kinds), `PegLedger::reserve_cost_floor`, its divisor,
`reserve_cost_key` and whatever they call, `opening_after_reserve_cost`, and `Node::reserve_cost_header` with
`Node::reserve_cost_asset` where it exists, `Node::custody_move_funded` and `Node::rebalance_fee_carried` where they exist, and
the Monero sweep's own gate and setter (`SweepLane::custody_move_funded`, `set_rebalance_fees`); the bonders' debt step is
`apply_reserve_cost`'s own lines. A revision without the rebalance check is modelled by the rule its `verify_rebalance` text
shows (the sender's own ledger in v3, none before). SIMULATED: a
custodian's fresh openings (a reserve per ledger), the Poseidon2 digests (`spend_frontier`, `commits_of_opening`), the cost proof
(the rule `prove_reserve_cost_from` proves, written from its text: W3 reads it), the fold (a cost is admitted when its ledger has
a floor, its once-id is not spent and the proof holds), the price marks, the part a sender holds, and the sweep lane's rounds,
settled set and wallet-judged fees (the gate reads the wallet only through `fees_in_flight`). Every loop runs over the five-row coin table.

usage: python3 -I -B tools/net/reserve_cost_home.py [WORK | <rev>] [sabotage]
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
import floor_witness as fw  # noqa: E402  (the shared extraction helpers)

NODE = 'monerousd-node-zkdag/src/'
PIN = fw.PIN
ARCHIVES = {'blake3': fw.ARCHIVES['blake3']}

SABOTAGE = {
    'floor-usdm-only': [('peg', '        crate::bridge_assets::by_psm_ledger(asset).or_else(|| crate::bridge_assets::by_coin_ledger(asset))\n    }\n\n    /// ⛔ A-F356 — THE LEDGER',
                         '        crate::bridge_assets::by_psm_ledger(asset)\n    }\n\n    /// ⛔ A-F356 — THE LEDGER')],
    'once-per-ledger': [('peg', '            Some(psm) => vault_ledger(ledger_vault(ledger), psm),', '            Some(_) => ledger,')],
    'once-across-vaults': [('peg', '            Some(psm) => vault_ledger(ledger_vault(ledger), psm),', '            Some(psm) => psm,')],
    'fits-no-bound': [('peg', '        cost > 0 && (cost <= floor || u128::from(cost).checked_mul(Self::RESERVE_COST_DIVISOR).is_some_and(|cap| left >= cap))',
                       '        cost > 0 && left >= 0')],
    'chooser-usdm-only': [('node', '        row.psm_ledger.into_iter().chain([row.coin_ledger]).find(|a| {', '        row.psm_ledger.into_iter().find(|a| {')],
    'chooser-coin-first': [('node', '        row.psm_ledger.into_iter().chain([row.coin_ledger]).find(|a| {', '        [row.coin_ledger].into_iter().chain(row.psm_ledger).find(|a| {')],
    'header-skips-chooser': [('node', '        let asset = self.reserve_cost_asset(asset, cost)?;\n', '')],
    'debt-on-coin-ledger': [('peg', '        crate::bridge_assets::by_coin_ledger(asset).is_none()\n    }\n\n    /// ⛔ A-F356 v3', '        true\n    }\n\n    /// ⛔ A-F356 v3')],
    'debt-skips-usdm': [('node', '        if crate::peg::PegLedger::reserve_cost_raises_debt(asset) {', '        if false {')],
    'par-dropped': [('peg', "        crate::bridge_assets::by_coin_ledger(asset).is_none()\n            || open.0.checked_sub", "        true\n            || open.0.checked_sub")],
    'par-one-atom-short': [('peg', '.is_some_and(|(left, owed)| left >= owed)', '.is_some_and(|(left, owed)| left + 10_000 >= owed)')],
    'header-skips-par': [('node', ' && crate::peg::PegLedger::reserve_cost_keeps_par(*a, o, cost)', '')],
    'gate-ignores-in-flight': [('node', 'in_flight.checked_add(fee).is_some_and(|all| self.reserve_cost_asset(asset, all).is_some())', 'Some(fee).is_some_and(|all| self.reserve_cost_asset(asset, all).is_some())')],
    'gate-open': [('node', '        fee > 0 && (self.custodian_id().is_none() || in_flight', '        fee > 0 && (true || in_flight')],
    'lane-btc-ungated': [('btc', 'return self.verify_consolidation(p, node, src).filter(|_| self.custody_move_funded(p, node));', 'return self.verify_consolidation(p, node, src);')],
    'lane-sol-ungated': [('sol', '        if r.legs.is_empty() && !self.custody_move_funded(r, node) {', '        if false {')],
    'lane-zec-ungated': [('zec', '        if handover && !self.custody_move_funded(r, node) {', '        if false {')],
    'lane-xmr-relays-unpriced': [('xsweep', 'Ok((fee, built)) if self.custody_move_funded(node, rpc, sid, fee) => match', 'Ok((fee, built)) if true => match')],
    'lane-xmr-rebalance-ungated': [('xpay', '|| !node.rebalance_fee_carried(from, crate::peg::XMR_PEG_ASSET_ID, fee) {', '|| false {')],
    'xmr-sweep-skips-rebalance': [('xsweep', 'let held = self.fees_in_flight(node, rpc).saturating_add(self.rebalance_fees);', 'let held = self.fees_in_flight(node, rpc);')],
    'xmr-runtime-hands-nothing': [('rt', '                    self.xmr_sweep.set_rebalance_fees(rebalances);\n', '')],
    'xmr-rebalance-on-sender': [('node', 'self.rebalance_part_held(from, asset).is_some_and(|p| crate::peg::PegLedger::reserve_cost_fits(self.ledger_here(asset), p.0, fee))',
                                 'self.custody_move_funded(asset, 0, fee)')],
    'xmr-sweep-reseated-checks-own': [('xsweep', '        if old_set(node, sid).is_some_and(|(vault, _)| vault != node.vault_here()) {\n            return fee > 0;\n        }\n', '')],
    'xmr-sweep-reseated-skips-fee': [('xsweep', '        if old_set(node, sid).is_some_and(|(vault, _)| vault != node.vault_here()) {\n            return fee > 0;', '        if old_set(node, sid).is_some_and(|(vault, _)| vault != node.vault_here()) {\n            return true;')],
    'xmr-part-fits-dropped': [('node', 'self.rebalance_part_held(from, asset).is_some_and(|p| crate::peg::PegLedger::reserve_cost_fits(self.ledger_here(asset), p.0, fee))',
                               'self.rebalance_part_held(from, asset).is_some()')],
    'key-skips-once': [('peg', '        h.update(&Self::reserve_cost_once_ledger(ledger).to_le_bytes());', '        h.update(&ledger.to_le_bytes());')],
}


# SIMULATED for a revision with no gate: it signed every custody move whatever its fee
NO_GATE = '    pub fn custody_move_funded(&self, _asset: u32, _in_flight: u64, _fee: u64) -> bool { true }\n'


def rebalance_rule(t):
    """The revision's own `Node::rebalance_fee_carried`, or the rule its `verify_rebalance` text shows (SIMULATED stand-in)."""
    own = fw.optional(fw.method, t['node'], 'rebalance_fee_carried')
    if own:
        return own
    if '|| !self.custody_move_funded(node, fee) {' in fw.method(t['xpay'], 'verify_rebalance'):
        # v3: the sending vault's own ledger, counting the rebalance fees it received itself (none in these cases)
        return '    pub fn rebalance_fee_carried(&self, _from: u32, asset: u32, fee: u64) -> bool { self.custody_move_funded(asset, 0, fee) }\n'
    return '    pub fn rebalance_fee_carried(&self, _from: u32, _asset: u32, _fee: u64) -> bool { true }\n'


def sweep_gate(t):
    """The revision's own Monero sweep gate and setter, or what its sweep did without them (SIMULATED stand-ins)."""
    x = t['xsweep']
    gate = fw.optional(fw.method, x, 'custody_move_funded') \
        or '    fn custody_move_funded(&self, _node: &Node, _rpc: &WalletRpc, _sid: &[u8; 32], _fee: u64) -> bool { true }\n'
    setter = fw.optional(fw.method, x, 'set_rebalance_fees') or '    pub fn set_rebalance_fees(&mut self, _atomic: u64) {}\n'
    return gate + setter


def typed(text, head):
    return fw.grab(text, r'^#\[derive\([^\n]*\)\]\n' + re.escape(head) + r' \{.*?^}\n', head)


def const(text, name, vis='pub '):
    return fw.grab(text, r'^' + re.escape(vis) + r'const ' + re.escape(name) + r':[^\n]*;\n', name)


def assoc_const(text, name):
    return fw.grab(text, r'^    pub const ' + re.escape(name) + r':[^\n]*;\n', name)


def assemble(rev, sabotage=''):
    t = {k: fw.src(rev, NODE + f + '.rs') for k, f in
         {'assets': 'bridge_assets', 'peg': 'peg', 'pool': 'peg_pool', 'node': 'node', 'sol': 'sol_payout', 'cost': 'reserve_cost_tx', 'ticket': 'cashout_ticket',
          'btc': 'btc_payout', 'zec': 'zec_payout', 'xsweep': 'xmr_sweep', 'xpay': 'xmr_payout', 'rt': 'node_runtime'}.items()}
    for path, find, repl in SABOTAGE.get(sabotage, []):
        if t[path].count(find) != 1:
            raise ValueError(f'sabotage {sabotage!r}: its text is not in {path} exactly once')
        t[path] = t[path].replace(find, repl)
    a, p, n = t['assets'], t['peg'], t['node']
    begin = a.index('pub const COINS:')
    table = a[begin:a.index('\n];', begin) + 3] + '\n'
    peg_ids = ['NATIVE_PEG_ASSET_ID', 'XMR_PEG_ASSET_ID', 'ETH_PEG_ASSET_ID', 'SOL_PEG_ASSET_ID', 'ZEC_PEG_ASSET_ID', 'COIN_BTC_ASSET_ID',
               'COIN_XMR_ASSET_ID', 'COIN_ETH_ASSET_ID', 'COIN_SOL_ASSET_ID', 'COIN_ZEC_ASSET_ID', 'ETH_PRICE_ASSET_ID', 'SOL_PRICE_ASSET_ID',
               'ZEC_PRICE_ASSET_ID', 'VAULT_LEDGER_BIT', 'VAULT_INDEX_MAX', 'RESERVED_PEG_ASSET_IDS', 'COIN_RATIO_BPS']
    impl_fns = ''.join(fw.optional(fw.method, p, m) for m in ['reserve_cost_row', 'reserve_cost_once_ledger', 'reserve_cost_fits', 'reserve_cost_raises_debt', 'reserve_cost_price_asset', 'reserve_cost_keeps_par'])
    apply = fw.method(n, 'apply_reserve_cost')
    # the bonders' debt step, as the revision writes it: from the door's verdict to the custodian's own seal
    m = re.search(r'            return outcome;\n        \}\n(.*?)        if let Some\(after\) = mine', apply, re.S)
    if not m or 'raise_custody_cost_debt' not in m.group(1):
        raise ValueError('apply_reserve_cost raises no custody debt the proof can read')
    debt_step = m.group(1)
    slots = fw.grab(p, r'^pub const BRIDGE_SLOTS: usize = ([^;]*);\n', 'BRIDGE_SLOTS')
    prog = ('#![allow(dead_code, unused_imports, unused_variables, unused_mut)]\n'
            'pub mod usdm_decider { pub mod confidential_solvency { // the cover width, read from the revision\'s decider\n'
            + fw.grab(fw.src(rev, 'monerousd-node-zkdag/vendor/Plonky3/usdm-decider/src/confidential_solvency.rs'), r'^pub const COVER_SLOTS: usize = \d+;', 'COVER_SLOTS') + ' } }\n'
            'pub mod spend_frontier { // SIMULATED: Poseidon2 digests; every claim compares them for equality only\n'
            '    pub type Digest4 = [u64; 4];\n'
            '    pub fn digest_to_lane_bytes(d: &Digest4) -> [u8; 32] { let mut o = [0u8; 32]; for (i, l) in d.iter().enumerate() { o[i * 8..i * 8 + 8].copy_from_slice(&l.to_le_bytes()); } o }\n'
            '    pub fn cm_bytes_to_leaf(b: &[u8; 32]) -> Digest4 { let mut d = [0u64; 4]; for i in 0..4 { d[i] = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()); } d } }\n'
            'pub mod cashout_ticket {\n' + ''.join(l + '\n' for l in t['ticket'].splitlines() if l.startswith('pub const KIND_')) + '}\n'
            'pub mod peg_pool {\n' + ''.join(const(t['pool'], c) for c in ['COIN_BTC_DENOMS', 'COIN_XMR_DENOMS']) + '}\n'
            'pub mod bridge_assets {\n'
            + typed(a, 'pub enum ChainView') + typed(a, 'pub enum DepositOpsec') + typed(a, 'pub enum AddressKind')
            + typed(a, 'pub struct BridgeCoin') + table + fw.top_fn(a, 'by_psm_ledger') + fw.top_fn(a, 'by_coin_ledger') + '}\n'
            'pub mod peg { use crate::usdm_decider;\n' + ''.join(const(p, c) for c in peg_ids) + slots
            + const(p, 'BRIDGE_LEDGERS') + fw.grab(p, r'^const fn bridge_ledgers_of_table\(\).*?^}\n', 'bridge_ledgers_of_table')
            + const(p, 'COIN_LEDGERS') + fw.grab(p, r'^const fn coin_ledgers_of_table\(\).*?^}\n', 'coin_ledgers_of_table')
            + const(p, 'CUSTODY_LEDGER_KINDS') + const(p, 'CUSTODY_KINDS', '') + fw.grab(p, r'^const fn custody_kinds_of\(.*?^}\n', 'custody_kinds_of')
            + ''.join(fw.top_fn(p, f) for f in ['vault_ledger', 'ledger_asset', 'ledger_vault', 'ledger_asset_checked'])
            + 'pub struct PegLedger;\nimpl PegLedger {\n'
            + fw.method(p, 'reserve_cost_floor') + assoc_const(p, 'RESERVE_COST_DIVISOR') + impl_fns
            + fw.method(p, 'reserve_cost_key') + fw.method(p, 'opening_after_reserve_cost')
            + '    // SIMULATED: the commitments of an opening (Poseidon2), equality only\n'
              '    pub fn commits_of_opening(r: u128, rb: crate::spend_frontier::Digest4, m: u128, mb: crate::spend_frontier::Digest4) -> (crate::spend_frontier::Digest4, crate::spend_frontier::Digest4) {\n'
              '        ([r as u64, (r >> 64) as u64, rb[0], rb[1]], [m as u64, (m >> 64) as u64, mb[0], mb[1]]) }\n'
            + '}\n}\n'
            'pub mod reserve_cost_tx { // SIMULATED: the header the extracted functions fill\n'
            '    #[derive(Clone, Copy, Debug, PartialEq, Eq)]\n'
            '    pub struct ReserveCostHeader { pub ledger: u32, pub cost: u64, pub txid: [u8; 32], pub post_reserve: crate::spend_frontier::Digest4 } }\n'
            'pub mod node {\n'
            '// SIMULATED: a custodian of vault `vault` (or a key holder no longer seated) and its fresh openings, a reserve and a\n'
            '// minted side per ledger asset\n'
            '// and the rebalance part it holds of a vault\'s slot, per (giving vault, ledger asset): its reserve\n'
            'pub struct Node { pub vault: u32, pub open: std::collections::BTreeMap<u32, u128>, pub minted: std::collections::BTreeMap<u32, u128>,\n'
            '    pub parts: std::collections::BTreeMap<(u32, u32), u128>, pub seated: bool }\n'
            'impl Node {\n'
            '    pub fn custodian_id(&self) -> Option<[u8; 32]> { self.seated.then_some([7; 32]) }\n'
            '    pub fn ledger_here(&self, a: u32) -> u32 { crate::peg::vault_ledger(self.vault, a) }\n'
            '    pub fn vault_here(&self) -> u32 { self.vault }\n'
            '    pub fn fresh_opening_for_asset(&self, a: u32) -> Option<(u128, crate::spend_frontier::Digest4, u128, crate::spend_frontier::Digest4)> {\n'
            '        self.open.get(&a).map(|r| (*r, [a as u64, 1, 2, 3], self.minted.get(&a).copied().unwrap_or(0), [4, 5, 6, 7])) }\n'
            '    pub fn rebalance_part_held(&self, from: u32, a: u32) -> Option<(u128, crate::spend_frontier::Digest4, u128, crate::spend_frontier::Digest4)> {\n'
            '        self.parts.get(&(from, a)).map(|r| (*r, [9; 4], 0, [9; 4])) }\n'
            + fw.optional(fw.method, n, 'reserve_cost_asset') + fw.method(n, 'reserve_cost_header') + (fw.optional(fw.method, n, 'custody_move_funded') or NO_GATE) + rebalance_rule(t) + '}\n}\n'
            'pub mod xmr_sweep { use std::collections::{BTreeMap, BTreeSet}; use crate::node::Node;\n'
            '// SIMULATED: the wallet-rpc handle (the gate reads the wallet only through `fees_in_flight`), a round as the gate reads it\n'
            '// (its fee once priced), the rounds this node\'s old wallets showed confirmed, and the sweeps\' fees its wallet judges true\n'
            '// and the chain has not booked\n'
            'pub struct WalletRpc;\n'
            'pub struct Round { pub fee: Option<u64> }\n'
            'pub struct SweepLane { pub rounds: BTreeMap<[u8; 32], Round>, pub settled: BTreeSet<[u8; 32]>, pub judged: u64, pub rebalance_fees: u64 }\n'
            '// SIMULATED: the vault of the old set a sweep empties: the node\'s own unless a claim names another\n'
            'thread_local! { pub static SET_VAULT: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) }; }\n'
            'fn old_set(node: &Node, _sid: &[u8; 32]) -> Option<(u32, ())> { Some((SET_VAULT.with(|v| v.get()).unwrap_or(node.vault), ())) }\n'
            'impl SweepLane {\n'
            '    fn is_settled(&self, sid: &[u8; 32], _r: &Round) -> bool { self.settled.contains(sid) }\n'
            '    pub fn fees_in_flight(&self, _node: &Node, _rpc: &WalletRpc) -> u64 { self.judged }\n'
            + sweep_gate(t) + '}\n'
            'pub fn gate(l: &SweepLane, node: &Node, sid: &[u8; 32], fee: u64) -> bool { l.custody_move_funded(node, &WalletRpc, sid, fee) }\n}\n'
            '// SIMULATED: the price marks (every ledger priced, coin ledgers too, so the rule is read by kind) and the debt word\n'
            'pub struct DebtPeg { pub debt: u64 }\n'
            'impl DebtPeg { pub fn raise_custody_cost_debt(&mut self, asset_id: u32, cost: u64) -> u64 { self.debt += cost; cost } }\n'
            'pub struct DebtNode { pub peg: DebtPeg }\n'
            'impl DebtNode { pub fn debt_step(&mut self, asset: u32, h: &reserve_cost_tx::ReserveCostHeader) {\n' + debt_step + '} }\n'
            'pub fn debt_of(asset: u32, cost: u64) -> u64 { let mut n = DebtNode { peg: DebtPeg { debt: 0 } }; '
            'n.debt_step(asset, &reserve_cost_tx::ReserveCostHeader { ledger: asset, cost, txid: [0; 32], post_reserve: [0; 4] }); n.peg.debt }\n'
            + MAIN.replace('//READS', reads(t)))
    return prog


def reads(t):
    p, n, s, c = t['peg'], t['node'], t['sol'], t['cost']
    prove = fw.method(p, 'prove_reserve_cost_from')
    check = fw.method(p, 'check_reserve_cost')
    w3 = all(x in prove for x in ['let floor = Self::reserve_cost_floor(ledger)?;', 'if cost == 0 || !Self::reserve_cost_keeps_par(ledger_asset_checked(ledger)?, open, cost) {',
                                  'let after = Self::opening_after_reserve_cost(open, cost, txid)?;',
                                  'let bound = if cost <= floor {', 'let scaled = u128::from(cost).checked_mul(Self::RESERVE_COST_DIVISOR)?;'])
    w3 = w3 and 'let Some(floor) = Self::reserve_cost_floor(ledger) else { return PegOutcome::BadRequest };' in check
    booked = fw.method(n, 'reserve_cost_booked')
    w2 = ('crate::peg::PegLedger::reserve_cost_key(ledger, txid)' in booked
          and 'crate::peg::PegLedger::reserve_cost_key(self.header.ledger, &self.header.txid)' in c)
    frame = fw.method(n, 'reserve_cost_ready_to_frame')
    w5 = ('let asset = crate::peg::ledger_asset(h.ledger);' in frame and 'self.reserve_cost_header(asset, h.cost, &h.txid) != Some(*h)' in frame
          and 'let open = self.fresh_opening_for_asset(asset)?;' in frame)
    owing = fw.method(s, 'replaced_empty')
    w6 = ('let ledger = node.ledger_here(crate::peg::SOL_PEG_ASSET_ID);' in owing and 'node.reserve_cost_booked(ledger, key)' in owing)
    lanes = lane_reads(t)
    return f'let reads = [{str(w2).lower()}, {str(w3).lower()}, {str(w5).lower()}, {str(w6).lower()}];\n    let lanes = [' + ', '.join(str(x).lower() for x in lanes) + '];'


def lane_reads(t):
    """SOURCE: each lane asks its gate before it signs a custody move (read from the revision's text; the gate itself is G1)."""
    def has(text, fn, *needles, owner=fw.method):
        try:
            body = owner(text, fn)
        except ValueError:
            return False
        return all(x in body for x in needles)
    btc = has(t['btc'], 'verify', 'return self.verify_consolidation(p, node, src).filter(|_| self.custody_move_funded(p, node));',
              'return self.verify_rebalance_move(p, node, src).filter(|_| self.custody_move_funded(p, node));') \
        and has(t['btc'], 'custody_move_funded', 'self.book.costs.values()', 's.proposal.legs.is_empty() || s.plan.rebalance_out.is_some()',
                'node.custody_move_funded(crate::peg::NATIVE_PEG_ASSET_ID,')
    sol = has(t['sol'], 'judge', 'if r.legs.is_empty() && !self.custody_move_funded(r, node) {') \
        and has(t['sol'], 'custody_move_funded', 'fees_in_flight(&self.costs.evidence,', 's.round.legs.is_empty()', 'node.custody_move_funded(crate::peg::SOL_PEG_ASSET_ID,')
    zec = has(t['zec'], 'judge', 'if handover && !self.custody_move_funded(r, node) {') \
        and has(t['zec'], 'custody_move_funded', 'self.handover_costs.values()', 's.handover.is_some()', 'node.custody_move_funded(crate::peg::ZEC_PEG_ASSET_ID,')
    xs = has(t['xsweep'], 'visit', '&& self.custody_move_funded(node, rpc, sid, *fee)', 'if !r.fee.is_some_and(|f| self.custody_move_funded(node, rpc, sid, f)) {',
             'Ok((fee, built)) if self.custody_move_funded(node, rpc, sid, fee) => match rpc.relay_unrelayed(&built) {') \
        and 'rpc.transfer_relay(' not in fw.method(t['xsweep'], 'visit') \
        and has(t['xsweep'], 'custody_move_funded', 'self.fees_in_flight(node, rpc).saturating_add(self.rebalance_fees)', 'node.custody_move_funded(crate::peg::XMR_PEG_ASSET_ID,')
    # the runtime hands the received rebalance fees in BEFORE the sweep's tick, from the lane that records them
    tick = fw.method(t['rt'], 'coin_lanes_tick')
    hand = 'let rebalances = self.xmr_payout.rebalance_fees_in_flight(&self.node);\n                    self.xmr_sweep.set_rebalance_fees(rebalances);'
    xs = xs and hand in tick and tick.index(hand) < tick.index('self.xmr_sweep.tick(')
    xp = has(t['xpay'], 'verify_rebalance', '|| !node.rebalance_fee_carried(from, crate::peg::XMR_PEG_ASSET_ID, fee) {')
    return [btc, sol, zec, xs, xp]


MAIN = r'''
use std::collections::{BTreeMap, HashSet};
use peg::PegLedger;

// SIMULATED: the cost proof `prove_reserve_cost_from` makes (W3 reads its text): a ledger with a floor, a fee above zero the
// reserve covers, and past the floor a reserve left of at least the divisor times the fee
fn prove_ok(ledger: u32, reserve: u128, cost: u64) -> bool {
    let Some(floor) = PegLedger::reserve_cost_floor(ledger) else { return false };
    if cost == 0 { return false; }
    let Some(after) = reserve.checked_sub(u128::from(cost)) else { return false };
    cost <= floor || u128::from(cost).checked_mul(PegLedger::RESERVE_COST_DIVISOR).is_some_and(|cap| after >= cap)
}

fn once(ledger: u32, txid: &[u8; 32]) -> [u8; 32] { PegLedger::reserve_cost_key(ledger, txid) }

// SIMULATED fold: admits a cost when its ledger books costs, its once-id is not spent and the proof holds; then the ledger's
// reserve falls and the id is spent
fn fold(spent: &mut HashSet<[u8; 32]>, books: &mut BTreeMap<u32, u128>, ledger: u32, cost: u64, txid: &[u8; 32]) -> bool {
    let asset = peg::ledger_asset(ledger);
    let id = once(ledger, txid);
    let reserve = books.get(&asset).copied().unwrap_or(0);
    let ok = PegLedger::reserve_cost_floor(ledger).is_some() && !spent.contains(&id) && prove_ok(ledger, reserve, cost);
    if ok { spent.insert(id); books.insert(asset, reserve - u128::from(cost)); }
    ok
}

// the cost lane on one custodian: the coin's lane judges onto its USDm ledger asset; the custodian's header; the framer forms
// it again from the header's own ledger (`reserve_cost_ready_to_frame`); the fold decides. Some(ledger) when booked
fn tick(vault: u32, books: &mut BTreeMap<u32, u128>, spent: &mut HashSet<[u8; 32]>, judged: u32, cost: u64, txid: &[u8; 32]) -> Option<u32> {
    let node = node::Node { vault, open: books.clone(), minted: BTreeMap::new(), parts: BTreeMap::new(), seated: true };
    let h = node.reserve_cost_header(judged, cost, txid)?;
    if node.reserve_cost_header(peg::ledger_asset(h.ledger), h.cost, &h.txid) != Some(h) { return None; }
    fold(spent, books, h.ledger, cost, txid).then_some(h.ledger)
}

fn orders(n: usize) -> Vec<Vec<usize>> {
    if n == 0 { return vec![Vec::new()]; }
    let mut out = Vec::new();
    for o in orders(n - 1) { for at in 0..=o.len() { let mut q = o.clone(); q.insert(at, n - 1); out.push(q); } }
    out
}

fn main() {
    //READS
    let mut fails = 0;
    let mut say = |ok: bool, what: &str, detail: String| {
        println!("{} {what}{}", if ok { "PASS" } else { "FAIL" }, if ok { String::new() } else { format!(": {detail}") });
        if !ok { fails += 1; }
    };
    let rows: Vec<(&str, u32, u32, u64)> = bridge_assets::COINS.iter().map(|c| (c.ticker, c.psm_ledger.unwrap_or(u32::MAX), c.coin_ledger, c.reserve_cost_floor)).collect();
    let tx = [0x5au8; 32];
    // CALIBRATION: with the coin's USDm reserve large, every coin's fee books on its USDm ledger
    let mut cal = Vec::new();
    for &(tk, psm, coin, floor) in &rows {
        for vault in [0u32, 3] {
            let mut books = BTreeMap::from([(psm, 1_000_000_000_000u128), (coin, 1_000_000_000_000u128)]);
            let got = tick(vault, &mut books, &mut HashSet::new(), psm, floor, &tx);
            if got != Some(peg::vault_ledger(vault, psm)) { cal.push(format!("{tk} vault {vault}: {got:?}")); }
        }
    }
    say(cal.is_empty(), "CALIBRATION: a coin whose USDm reserve takes the fee books it on its USDm ledger, in vault 0 and a composite vault", cal.join(", "));
    // H1: a coin held only as coin notes (its USDm reserve 0) with coins above its notes: the fee books on its coin ledger, out of
    // those coins, and the books meet custody
    let mut h1 = Vec::new();
    for &(tk, psm, coin, floor) in &rows {
        let custody = 50_000_000_000u128;
        let mut books = BTreeMap::from([(psm, 0u128), (coin, custody)]);
        let n = node::Node { vault: 2, open: books.clone(), minted: BTreeMap::from([(coin, custody - u128::from(floor))]), parts: BTreeMap::new(), seated: true };
        let got = n.reserve_cost_header(psm, floor, &tx).and_then(|h| fold(&mut HashSet::new(), &mut books, h.ledger, floor, &tx).then_some(h.ledger));
        let left = custody - u128::from(floor);
        if got != Some(peg::vault_ledger(2, coin)) || books[&coin] != left || books[&psm] != 0 {
            h1.push(format!("{tk}: booked on {got:?}, coin ledger {} against custody {left}", books[&coin]));
        }
    }
    say(h1.is_empty(), "H1: a coin held only as coin notes books its sweep fee on its coin ledger out of the coins above its notes; that reserve then equals custody",
        h1.join("; "));
    // H2: a USDm reserve that covers the fee but past the floor would leave under the divisor times it: the coin ledger books it
    let mut h2 = Vec::new();
    for &(tk, psm, coin, floor) in &rows {
        let cost = floor + 1;
        let mut books = BTreeMap::from([(psm, u128::from(cost) * 50), (coin, u128::from(cost) * 1_000)]);
        let got = tick(1, &mut books, &mut HashSet::new(), psm, cost, &tx);
        if got != Some(peg::vault_ledger(1, coin)) { h2.push(format!("{tk}: {got:?}")); }
    }
    say(h2.is_empty(), "H2: a USDm reserve the fee fits but whose bound it breaks gives way to the coin ledger", h2.join(", "));
    // H3: neither ledger takes the fee: nothing books (it waits, counted in flight), on any revision
    let mut h3 = Vec::new();
    for &(tk, psm, coin, floor) in &rows {
        let mut books = BTreeMap::from([(psm, u128::from(floor) / 2), (coin, u128::from(floor) / 2)]);
        if let Some(l) = tick(0, &mut books, &mut HashSet::new(), psm, floor, &tx) { h3.push(format!("{tk}: booked on {l:#x}")); }
    }
    say(h3.is_empty(), "H3: a fee neither of the coin's reserves covers books nowhere (no reserve goes under zero)", h3.join(", "));
    // O1: one move, one booking: a coin ledger's once-id is its USDm ledger's in the same vault; vaults and moves stay apart
    let mut o1 = Vec::new();
    for &(tk, psm, coin, _) in &rows {
        for vault in [0u32, 1, 9] {
            if once(peg::vault_ledger(vault, coin), &tx) != once(peg::vault_ledger(vault, psm), &tx) { o1.push(format!("{tk} vault {vault}: two ids")); }
        }
        if once(peg::vault_ledger(1, coin), &tx) == once(peg::vault_ledger(2, coin), &tx) { o1.push(format!("{tk}: vaults share an id")); }
        if once(psm, &tx) == once(psm, &[0x5b; 32]) { o1.push(format!("{tk}: moves share an id")); }
    }
    say(o1.is_empty(), "O1: both ledgers of a coin key one move under one once-id; another vault or another move keys another", o1.join(", "));
    // O2: the fold books one move once: booked on one of the coin's ledgers, a second object on the other is refused
    let mut o2 = Vec::new();
    for &(tk, psm, coin, floor) in &rows {
        for (first, second) in [(coin, psm), (psm, coin)] {
            let mut books = BTreeMap::from([(psm, 1_000_000_000_000u128), (coin, 1_000_000_000_000u128)]);
            let mut spent = HashSet::new();
            let a = fold(&mut spent, &mut books, peg::vault_ledger(4, first), floor, &tx);
            let b = fold(&mut spent, &mut books, peg::vault_ledger(4, second), floor, &tx);
            if a && b { o2.push(format!("{tk}: booked on both ledgers")); }
        }
    }
    say(o2.is_empty(), "O2: a move booked on either ledger of its coin is refused on the other (the reserves fall by one fee, once)", o2.join(", "));
    // N1: the SOL and ZEC lanes' owing test (`reserve_cost_booked` on the USDm ledger, W6) clears once the coin ledger books the fee
    let mut n1 = Vec::new();
    for &(tk, psm, coin, floor) in &rows {
        let mut books = BTreeMap::from([(psm, 0u128), (coin, 10_000_000_000_000u128)]);
        let mut spent = HashSet::new();
        tick(5, &mut books, &mut spent, psm, floor, &tx);
        if !spent.contains(&once(peg::vault_ledger(5, psm), &tx)) { n1.push(tk.to_string()); }
    }
    say(n1.is_empty(), "N1: in a coin-notes-only vault the lanes' owing test (the USDm ledger's once-id) reads booked, so a replaced row can retire",
        n1.join(", "));
    // F1: the floor: both ledgers of a coin carry the coin's floor; a reserved slot none
    let mut f1 = Vec::new();
    for &(tk, psm, coin, floor) in &rows {
        if PegLedger::reserve_cost_floor(coin) != Some(floor) || PegLedger::reserve_cost_floor(psm) != Some(floor) { f1.push(tk.to_string()); }
    }
    for id in peg::RESERVED_PEG_ASSET_IDS { if PegLedger::reserve_cost_floor(id).is_some() { f1.push(format!("reserved {id}")); } }
    say(f1.is_empty(), "F1: a coin's coin ledger and USDm ledger both carry its floor; a reserved slot backs nothing and books no cost", f1.join(", "));
    // D1: the bonders' debt (R6): a USDm ledger's fee raises it; a coin ledger's fee, carried by its notes, raises none, even where
    // a price stands under the coin ledger's id (the rule is the ledger's kind)
    let d1: Vec<String> = rows.iter().filter(|r| debt_of(r.1, 777) != 777 || debt_of(r.2, 777) != 0).map(|r| r.0.to_string()).collect();
    say(d1.is_empty(), "D1: a USDm ledger's fee becomes the bonders' debt; a coin ledger's fee, taken from coins no note claims, raises none", d1.join(", "));
    // P1 (Codex REVIEW 39255546d2ea67ba, R6): a user's note never pays for custody. A coin ledger whose notes claim its whole reserve
    // books no fee; with coins above its notes it books up to them and the reserve after still backs every note; one atom more, none
    let mut p1 = Vec::new();
    for &(tk, psm, coin, floor) in &rows {
        for vault in [0u32, 6] {
            let reserve = 40_000_000_000u128;
            let at = |float: u128| node::Node { vault, open: BTreeMap::from([(psm, 0u128), (coin, reserve)]), minted: BTreeMap::from([(coin, reserve - float)]), parts: BTreeMap::new(), seated: true };
            if let Some(h) = at(0).reserve_cost_header(psm, floor, &tx) { p1.push(format!("{tk} v{vault}: notes at par paid a fee on {:#x}", h.ledger)); }
            match at(u128::from(floor)).reserve_cost_header(psm, floor, &tx) {
                Some(h) if h.ledger == peg::vault_ledger(vault, coin) => {}
                got => p1.push(format!("{tk} v{vault}: coins above the notes did not carry the fee: {got:?}")),
            }
            if at(u128::from(floor) - 1).reserve_cost_header(psm, floor, &tx).is_some() { p1.push(format!("{tk} v{vault}: a fee one atom past the float booked")); }
        }
    }
    say(p1.is_empty(), "P1: a coin ledger books a fee only out of coins above its notes, never leaving a note short (R6)", p1.join("; "));
    // G1: the gate before a custody move: signed only while one ledger carries the fees in flight and this one without its notes
    let mut g1 = Vec::new();
    for &(tk, psm, coin, floor) in &rows {
        let f = u128::from(floor);
        let gate = |usdm: u128, float: u128, seated: bool, in_flight: u64, fee: u64| node::Node { vault: 1, open: BTreeMap::from([(psm, usdm), (coin, 1_000 * f)]), minted: BTreeMap::from([(coin, 1_000 * f - float)]), parts: BTreeMap::new(), seated }.custody_move_funded(psm, in_flight, fee);
        if !gate(1_000 * f, 0, true, 0, floor) { g1.push(format!("{tk}: an over-collateralized USDm reserve did not carry the move")); }
        if gate(0, 0, true, 0, floor) { g1.push(format!("{tk}: notes at par would have paid the move")); }
        if !gate(0, 2 * f, true, floor, floor) { g1.push(format!("{tk}: a float carrying the fees in flight and this one refused")); }
        if gate(0, 2 * f, true, floor + 1, floor) { g1.push(format!("{tk}: the fees in flight were not counted")); }
        if gate(1_000 * f, 0, true, 0, 0) { g1.push(format!("{tk}: a move of no fee passed")); }
        if !gate(0, 0, false, 0, floor) { g1.push(format!("{tk}: a key holder no longer seated was stopped from its old key's move")); }
    }
    say(g1.is_empty(), "G1: a custody move is signed only while a ledger carries every fee in flight and its own without the notes", g1.join("; "));
    // M: Monero, one ledger, one count. A rebalance's fee comes out of what is sent and the receiving vault books it; a sweep's
    // is booked by the swept key's own vault. Vault 2 asks to move its part to vault 1; vault 1 signs sweeps through its gate
    // before the part's arrival is recorded, after it is recorded but before the part is taken in, or after; then every fee
    // pending on vault 1's ledger is booked, one at a time, in every order, through the header and the door model (`tick`)
    let xmr = peg::XMR_PEG_ASSET_ID;
    let fl = rows.iter().find(|r| r.1 == xmr).map(|r| r.3).expect("Monero's row");
    let big = u128::from(fl);
    let sender = |own: u128, part: u128| node::Node { vault: 2, open: BTreeMap::from([(xmr, own)]), minted: BTreeMap::new(), parts: BTreeMap::from([((2, xmr), part)]), seated: true };
    // whether vault 2's custodian signs the move: the set pays the part less its fee (`verify_rebalance`), and the check
    let moves = |own: u128, part: u128, fee: u64| u128::from(fee) <= part && sender(own, part).rebalance_fee_carried(2, xmr, fee);
    let (mut m1, mut cases, mut moved_n, mut late_both) = (Vec::new(), 0usize, 0usize, 0usize);
    for rf in [fl / 4, 2 * fl] {
        for part in [u128::from(rf), 3 * big, 101 * u128::from(rf), 1_000 * big] {
            for own in [0, 1_000 * big] {
                for mine in [0, big / 2, 50 * big, 1_000 * big] {
                    for sweeps in [vec![fl / 4], vec![fl / 4, fl / 4], vec![2 * fl], vec![fl / 2, 2 * fl, fl / 4]] {
                        for timing in 0..3u8 {
                            cases += 1;
                            let moved = moves(own, part, rf);
                            let mut lane = xmr_sweep::SweepLane { rounds: BTreeMap::new(), settled: Default::default(), judged: 0, rebalance_fees: 0 };
                            let mut reserve = mine;
                            // timing 1: the arrival recorded (its fee handed in) before the sweeps, the part taken in after them;
                            // timing 2: both before them; timing 0: both after them
                            if moved && timing >= 1 { lane.set_rebalance_fees(rf); }
                            if moved && timing == 2 { reserve += part; }
                            let mut fees = Vec::new();
                            for (k, &f) in sweeps.iter().enumerate() {
                                let b = node::Node { vault: 1, open: BTreeMap::from([(xmr, reserve)]), minted: BTreeMap::new(), parts: BTreeMap::new(), seated: true };
                                let sid = [k as u8 + 1; 32];
                                if xmr_sweep::gate(&lane, &b, &sid, f) { lane.rounds.insert(sid, xmr_sweep::Round { fee: Some(f) }); fees.push(f); }
                            }
                            if moved && timing == 0 { lane.set_rebalance_fees(rf); }
                            if moved && timing <= 1 { reserve += part; }
                            if moved { moved_n += 1; if timing == 2 && !fees.is_empty() { late_both += 1; } fees.push(rf); }
                            for order in orders(fees.len()) {
                                let (mut books, mut spent) = (BTreeMap::from([(xmr, reserve)]), HashSet::new());
                                let stuck = order.iter().find(|&&i| { let mut tx = [0u8; 32]; tx[0] = i as u8 + 1; tick(1, &mut books, &mut spent, xmr, fees[i], &tx).is_none() });
                                if let Some(&i) = stuck {
                                    if m1.len() < 3 { m1.push(format!("part {part} at fee {rf} (sender {own}), vault 1 at {mine}, timing {timing}: fees {fees:?} booked in order {order:?} stopped at {}", fees[i])); }
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    say(m1.is_empty() && moved_n > 0 && late_both > 0,
        "M1: every Monero fee pending on a vault's ledger books, in every order: the sweeps its gate signed beside the rebalance fees it received, each part carrying its own",
        format!("{cases} cases, {moved_n} rebalances moved, {late_both} with sweeps signed after the part came: {}", m1.join("; ")));
    let mut m2 = Vec::new();
    for rf in [fl / 4, 2 * fl] {
        if !moves(0, 101 * u128::from(rf), rf) { m2.push(format!("a part of 101 times its fee {rf} was not moved from a sender holding nothing more")); }
        if moves(1_000 * big, 101 * u128::from(rf) - 1, rf) && rf > fl { m2.push(format!("a part one atom short of carrying its fee {rf} was moved")); }
    }
    if moves(1_000 * big, 3 * big, 2 * fl) { m2.push("a part of 3 floors moved at a fee of 2 floors, which the receiving ledger may never book".into()); }
    say(m2.is_empty(), "M2: a rebalance move is signed on whether its part carries its fee, never on the sender's own ledger (the receiver books it)", m2.join("; "));
    let after = node::Node { vault: 1, open: BTreeMap::from([(xmr, 202 * big)]), minted: BTreeMap::new(), parts: BTreeMap::new(), seated: true };
    let (mut with, mut without) = (xmr_sweep::SweepLane { rounds: BTreeMap::new(), settled: Default::default(), judged: 0, rebalance_fees: 0 }, xmr_sweep::SweepLane { rounds: BTreeMap::new(), settled: Default::default(), judged: 0, rebalance_fees: 0 });
    with.set_rebalance_fees(2 * fl);
    without.set_rebalance_fees(0);
    let (refused, signed) = (!xmr_sweep::gate(&with, &after, &[1; 32], fl / 4), xmr_sweep::gate(&without, &after, &[1; 32], fl / 4));
    say(refused && signed, "M3: the sweep's gate counts the received rebalance fees: a sweep that would take the room a received part's fee needs waits",
        format!("refused with the rebalance fee {refused}, signed without it {signed}"));
    // M4: vault 1's old key is swept; one member now sits in vault 3 (a re-cut moved it), one still in vault 1, both ledgers at nothing
    xmr_sweep::SET_VAULT.with(|v| v.set(Some(1)));
    let idle = xmr_sweep::SweepLane { rounds: BTreeMap::new(), settled: Default::default(), judged: 0, rebalance_fees: 0 };
    let at = |vault: u32| node::Node { vault, open: BTreeMap::from([(xmr, 0)]), minted: BTreeMap::new(), parts: BTreeMap::new(), seated: true };
    let (moved_signs, stayed_refuses, no_fee) = (xmr_sweep::gate(&idle, &at(3), &[1; 32], fl / 4), !xmr_sweep::gate(&idle, &at(1), &[1; 32], fl / 4), xmr_sweep::gate(&idle, &at(3), &[1; 32], 0));
    xmr_sweep::SET_VAULT.with(|v| v.set(None));
    say(moved_signs && stayed_refuses && !no_fee,
        "M4: a sweep member seated in another vault signs on the judgement of the members seated in the swept key's vault; those still check",
        format!("moved member signs {moved_signs}, member still seated refuses an uncarried fee {stayed_refuses}, a move of no fee signed {no_fee}"));
    let lane_names = ["L1: Bitcoin's consolidation and rebalance move are signed only through the gate, on the BTC ledgers",
        "L2: Solana's sweep and hand-over are signed only through the gate, counting held fees and other custody rounds",
        "L3: Zcash's hand-over is signed only through the gate, counting held hand-overs and other hand-over rounds",
        "L4: a Monero sweep is signed or built only through the gate, counting the received rebalance fees the runtime hands it first; a one-custodian wallet prices it before it relays",
        "L5: Monero's rebalance move is signed only on a fee its part carries (the receiving vault books it)"];
    for (ok, name) in lanes.iter().zip(lane_names) { say(*ok, name, "not in the revision's text".into()); }
    // C1: compatibility: a USDm ledger's once-id is the bytes it was before (costs already booked keep their id)
    let mut h = blake3::Hasher::new_derive_key("MonerousD reserve cost v1");
    h.update(&peg::vault_ledger(3, peg::SOL_PEG_ASSET_ID).to_le_bytes());
    h.update(&tx);
    say(*h.finalize().as_bytes() == once(peg::vault_ledger(3, peg::SOL_PEG_ASSET_ID), &tx),
        "C1: a USDm ledger's once-id keeps the bytes it had (every cost booked before is still refused a second time)", String::new());
    let names = ["W2: the spent-set test and the object's own id both go through `reserve_cost_key`",
        "W3: the custodian's prove and the cost door read the floor and bound this proof models",
        "W5: the framer forms the header again from the header's own ledger and proves from that ledger's opening",
        "W6: the SOL lane's owing test reads the USDm ledger's once-id"];
    for (ok, name) in reads.iter().zip(names) { say(*ok, name, "not in the revision's text".into()); }
    std::process::exit(i32::from(fails > 0));
}
'''


def run(rev='WORK', sabotage=''):
    t = time.monotonic()
    externs = []
    for name, (file, digest) in ARCHIVES.items():
        p = PIN / file
        if hashlib.sha256(p.read_bytes()).hexdigest()[:16] != digest:
            print(f'the {name} archive is not the pinned one')
            return 2
        externs += ['--extern', f'{name}={p}']
    prog = assemble(rev, sabotage)
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'c.rs').write_text(prog)
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', '-O', '-L', 'dependency=' + str(PIN), *externs, 'c.rs', '-o', 'c'],
                           cwd=tmp, capture_output=True, text=True, timeout=120)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
            return 2
        r = subprocess.run(['./c'], cwd=tmp, capture_output=True, text=True, timeout=20)
        print(r.stdout, end='')
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t) * 1000)} ms (openings, Poseidon2 digests, the cost proof, the fold '
          f'and price marks SIMULATED; blake3 the pinned archive\'s own)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
