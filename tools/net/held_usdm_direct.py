#!/usr/bin/env python3
# Copyright (c) 2026, The MoneroUSD Protocol
# SPDX-License-Identifier: Apache-2.0
"""A-F357 (wallet): A HELD COIN TO USDm THROUGH ITS OWN RESERVE, isolated, from the quote to the screen.

Since 2026-12-13 Ether, SOL and Zcash have USDm reserves of their own (their rows name a `psm_ledger`). The wallet still sent their
USDm through the SAT pools to a fresh Monero address and then into Monero's reserve (`usdm_hop_open`). Now a held pieced coin's USDm
is minted by its own reserve: every standard piece is its own deposit to that reserve, stated WHOLE so it leaves the person's key as
its standard amount, every piece planned before any is sent; the quote is the same plan; the approval and the screen name the route;
the confirmation shows the 0.10 % cash-in fee the mint owes, not the pools' 0.25 % swap fee.

Compiled from the revision: holdings.rs `rungs_quote`, `rungs_swap`, `rung_pieces`, `rungs_quote_json`, `usdm_direct`,
`pieced_route`, `usdm_piece_plan`, `usdm_direct_quote`, `usdm_direct_swap`, `usdm_via_hop_quote`, `usdm_hop_coin`, `held_row`,
`swap_fee_usd`, `net_of_swap_fee`, `POOLED_TARGETS`; lib.rs `held_usdm_plan`, `held_coin_buy_usdm`, `deposit_sweep_fee`,
`deposit_atomic_for`, `deposit_units_at`, `usdm_atomic_for_units`, `interface_fee`, `usdm_to_atomic`, `swap_fee_sat` and their
constants; peg_pool.rs `split_to_coin_denoms`; peg.rs `priced_value`, `required_ratio_bps`, `mint_is_covered_by_priced_deposit`
(the custodians' rule); liquidation.rs `PRICE_SCALE`. Run by node from dist/app.js: `checkedSwapQuote`, `matchesPieceQuote`,
`publishedPieces`, `receiptId`, `pieceSwapText`, `pushCashInFee`, `pushAppFee`, `appFeeLine`.
SIMULATED: the coin rows (S0 reads the real ones), the chain's price mark and backing ratio, the Buy card's record (`buy_swap_coin`,
S1 reads the rule it states), the swap file, each chain's transfer, the pools and the Monero hop.

  S0 the real coin table: ETH, SOL and ZEC name a USDm ledger, with the kinds, decimals and pieces simulated here
  S1 the Buy card's record states `deposit_atomic_for` (lib.rs); custodians refuse only less arriving than the stated deposit and
     check the mint against it (node.rs)
  D1 the quote to USDm: what the coin's own reserve mints for every piece (each the most the custodians cover), its route, the
     cash-in fee, no pools' swap fee, nothing asked of the pools or the hop, nothing recorded
  D2 the swap to USDm: one record a piece stated whole, each piece sent as its standard amount to its own address, every receipt
     piece the quote's, the USDm minted the quote's at the same mark; no hop, no pools
  D3 every piece of every coin, unit values 0.31 to 300 USDm atoms and ratios 100 to 300 %: the piece leaves whole, the custodians
     cover it, the mint is the most they cover; where the most a piece covers needs fewer units (CALIBRATION, counted) the wire
     still carries the piece
  D4 a price at which one piece mints nothing refuses the whole swap: nothing recorded, nothing sent
  D5 a payment whose answer is lost at the second piece: the first is paid, the second's record stays open stating the whole piece,
     nothing more is sent, and the reply says so (PARTIAL: one submitted, one uncertain), never a bare error
  P1 the Ether fee rises at the third piece: two pieces submitted, the third refused before its payment is asked (its record closes),
     the rest never sent; the reply's amounts in each state are the saved order's, as reopening reads them
  P2 SOL's answer is lost at the second piece: one submitted, one uncertain (its record stays open, the saved order says `sending`),
     the rest never sent
  P3 the fee rises before the first piece: a plain refusal, nothing sent, no saved order left, the record it opened closed
  R1 reopening after the runner minted: each piece's state, which mints are credited for good (one of two), the USDm final
  R2 each submitted piece is checked against its order: a record stating another deposit, a record naming another payment, another
     amount leaving the key, a fee above the order's: each named, and a piece that differs is never shown credited
  R3 a save lost after the payment left (the order still says `sending`): the record's paid transaction settles it as submitted
  R4 an order whose every piece is credited stays shown until three days after it opened, then is dropped
  R5 a complete swap's saved order: every piece submitted at its whole amount and a fee no higher than the order's
  S2 the reopen command is registered in the app's handler list and granted to the wallet window (the app refuses an ungranted one)
  D6 Monero's whole transfer pays only what the deposit needs (the rest stays held); a deposit carrying a sweep fee is never stated
     whole and refuses before anything is recorded
  D7 a coin with no reserve (a harness-only row) still takes the hop; every coin's SAT swap is unchanged
  D8 the approval names each coin's own reserve for USDm and the SAT pools for SAT
  U1 the screen's own checks accept the quote and the receipt
  U2 the screen's preview names the coin's own reserve for USDm (never the pools or Monero), and the pools for SAT
  U3 the confirmation carries the cash-in fee line and no pools' swap fee line
  U4 a swap stopped partway: the screen shows what was sent, what is uncertain and what was never sent, from the reply's report
  U5 a report whose pieces are not the quote's is refused (the generic warning, never its figures)
  U6 reopening the swap form asks for the coin's saved swaps and shows each, piece by piece, with any piece that differs

  Codex review of 786501c2b (where each piece ends; the fee the person approved):
  F1 the chain's fee rising after the person approved it (Ether 20 to 30 gwei, SOL 5,000 to 6,000 lamports) refuses every piece
     before it is sent, to USDm and through the pools: nothing sent, nothing saved, any record it opened closed
  E1 Earn's deposit from a held coin: the quote names the piece fee (a maximum for Ether only); the deposit at the approved fee sends
     every piece whole; a fee above the approved one is never paid
  F4 Ether's figure is its maximum: reopening shows it as one until the piece is mined, then what its receipt says it paid, read
     once and kept; SOL's fee is the fee itself
  R6 a paid fee above the approved figure is named as differing from the order
  O1 one piece final and the rest never sent: settled, not delivered, never "every piece"
  O2 a piece whose payment may have left and whose record closed with nothing minted is unresolved, and its order is never dropped
  O3 a piece sent and its record closed with nothing minted is unresolved
  O4 a piece whose record says its coins came back is recovered
  O5 every piece final: delivered
  S3 the approvals name the piece fee (Ether and SOL at most, Zcash exactly) and Earn's page sends it (text)
  U7 the screen sends the quote's piece fee with the swap and refuses a pieced quote without one
  U8 the confirmation calls Ether's fee a maximum, SOL's not
  U9 reopening shows where each swap stands (delivered, partly delivered, unresolved with why, returned) and the fees paid or at most
  R1 and R4 are restated on `settled`/`delivered` (the field `closed` is gone); U5 also refuses a report whose flags disagree with
  its pieces.

    python3 -I -B tools/net/held_usdm_direct.py <rev|WORK> [sabotage]
"""
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import floor_witness as fw  # noqa: E402  (the shared extraction helpers)

NODE = 'monerousd-node-zkdag/src/'
FILES = {'lib': 'monerousd-wallet-v2/src-tauri/src/lib.rs', 'hold': 'monerousd-wallet-v2/src-tauri/src/holdings.rs',
         'app': 'monerousd-wallet-v2/dist/app.js', 'assets': NODE + 'bridge_assets.rs', 'pool': NODE + 'peg_pool.rs',
         'peg': NODE + 'peg.rs', 'liq': NODE + 'liquidation.rs', 'btc': NODE + 'btc_tx.rs', 'node': NODE + 'node.rs',
         'cap': 'monerousd-wallet-v2/src-tauri/capabilities/default.json'}
PIN = fw.PIN
ARCHIVES = {'serde_json': ('libserde_json-63dd260d21f32af9.rlib', 'fa82ebe2a07b72da'), 'serde': ('libserde-fcc74e5b14a52b0f.rlib', '33b18ee2ba52c6e7')}

SABOTAGE = {
    'swap-takes-the-hop': [('hold', '    if to == "USDm" && usdm_direct(row) {\n        return usdm_direct_swap(', '    if to == "USDm" && false {\n        return usdm_direct_swap(')],
    'quote-takes-the-hop': [('hold', '        if usdm_direct(row) {\n            usdm_direct_quote(', '        if false {\n            usdm_direct_quote(')],
    'piece-not-whole': [('hold', 'crate::held_coin_buy_usdm(row.ticker, rungs[i], true,', 'crate::held_coin_buy_usdm(row.ticker, rungs[i], false,')],
    'stated-after-pay': [('lib', '        row.deposit_atomic = Some(units);\n        commit_swap_rows(&path, std::slice::from_ref(row), None).map_err(|_| "The deposit could not be recorded. Nothing was sent.")?;\n',
                          '        row.deposit_atomic = Some(units);\n')],
    'no-plan-first': [('hold', '    usdm_piece_plan(row, rungs)?;\n    let opened_ms = crate::now_ms();', '    let opened_ms = crate::now_ms();')],
    'quote-own-sum': [('hold', '    let usdm: f64 = minted.iter().sum();', '    let usdm: f64 = minted.iter().sum::<f64>() * 1.001;')],
    'no-cash-in-fee': [('hold', '    q["cash_in_fee_usd"] = serde_json::json!(fee as f64 / 1e8);\n', '')],
    'pool-fee-kept': [('hold', '        o.remove("app_fee_usd");\n', '')],
    'whole-on-sweep-coin': [('lib', '    if whole && deposit_sweep_fee(asset) != Some(0) {', '    if false {')],
    'approval-says-pools': [('hold', '=> "through its own reserve",', '=> "through the SAT pools",')],
    'screen-route-pools': [('app', "  const direct = to === 'USDm' && !!q.via;\n  const route", "  const direct = false;\n  const route")],
    'screen-no-cash-in-fee': [('app', '  if (q && q.cash_in_fee_usd != null) lines.push(', '  if (false) lines.push(')],
    # Codex review of a80ee4cdc: a swap stopped partway, and reopening it
    'partial-is-an-error': [('hold', '        Some(why) => {\n            out["verdict"] = serde_json::json!("PARTIAL");', '        Some(why) => {\n            if true { return Err(why); }\n            out["verdict"] = serde_json::json!("PARTIAL");')],
    'no-fee-bound': [('hold', '            if p.fee_wei > fee_ceiling {', '            if false {')],
    'sol-unsaved-before-publish': [('hold', '            before_publish()?;\n            publish_sol(', '            publish_sol(')],
    'unpaid-record-left-open': [('hold', '                    close_unpaid_record(&addr);', '                    let _ = &addr;')],
    'deposit-unchecked': [('hold', '    if r.deposit_atomic != Some(p.units) {', '    if false {')],
    'payment-unchecked': [('hold', '        (Some(a), Some(b)) if a != b =>', '        (Some(a), Some(b)) if false && a != b =>')],
    'fee-unchecked': [('hold', '    if above(&p.fee_atomic) || above(&p.fee_paid_atomic) {', '    if false {')],
    'credit-without-final': [('hold', '        0 if minted && rec.is_some_and(|r| r.credit_final) => (0, ""),', '        0 if minted => (0, ""),')],
    'record-payment-ignored': [('hold', 'let txid = p.txid.clone().or_else(|| rec.as_ref().and_then(|r| r.funded_txid.clone()));', 'let txid = p.txid.clone();')],
    'dropped-at-once': [('hold', 'if report["done"] == true && now.saturating_sub(o.opened_ms) > HOP_OPEN_MS {', 'if report["done"] == true {')],
    'reopen-not-granted': [('cap', '    "allow-wallet-usdm-direct-swaps",\n', '')],
    'screen-partial-generic': [('app', "  if (r?.verdict === 'PARTIAL' && r.to === quote.to && directReportMatches(r, quote)) throw", "  if (false) throw")],
    'screen-report-unchecked': [('app', '    && r.pieces.every((p, i) => p?.piece === quote.pieces[i] && states.includes(p.state)', '    && r.pieces.every((p, i) => states.includes(p.state)')],
    'screen-no-reopen': [('app', '  showDirectSwaps(c, n);\n  let seq = 0;', '  let seq = 0;')],
    # Codex review of 786501c2b
    'fee-not-carried': [('hold', 'return usdm_direct_swap(row, &rungs, rest, approved);', 'return usdm_direct_swap(row, &rungs, rest, self::piece_fee_atomic(row)?);')],
    'pool-fee-not-carried': [('hold', 'let r = direct_piece_send(row, &addr, exact, approved, || Ok(()))?;\n        sent.push(serde_json::json!({ "swap_id": q["swap_id"], "piece": piece, "txid": r["txid"] }));\n    }\n    let mut out',
                              'let r = direct_piece_send(row, &addr, exact, u128::MAX, || Ok(()))?;\n        sent.push(serde_json::json!({ "swap_id": q["swap_id"], "piece": piece, "txid": r["txid"] }));\n    }\n    let mut out')],
    'earn-fee-not-carried': [('hold', 'let r = direct_piece_send(row, &addr, exact, approved, || Ok(()))?;\n        sent.push(serde_json::json!({ "swap_id": q["swap_id"], "piece": piece, "txid": r["txid"] }));\n    }\n    Ok(serde_json::json!({ "coin": coin',
                              'let r = direct_piece_send(row, &addr, exact, u128::MAX, || Ok(()))?;\n        sent.push(serde_json::json!({ "swap_id": q["swap_id"], "piece": piece, "txid": r["txid"] }));\n    }\n    Ok(serde_json::json!({ "coin": coin')],
    'quote-no-fee': [('hold', '    q["piece_fee_atomic"] = serde_json::json!(fee_atomic.to_string());\n', '')],
    'closed-record-pending': [('hold', '        0 if minted || !closed => (1, ""),', '        0 => (1, ""),')],
    'closed-uncertain-resolved': [('hold', '        _ if closed => (3, "its payment may have left', '        _ if closed => (4, "its payment may have left')],
    'reclaim-unrecovered': [('hold', '        _ if status == "reclaimed" => (2, ""),\n', '')],
    'delivered-any-final': [('hold', 'let delivered = !order.pieces.is_empty() && m[0] as usize == order.pieces.len();', 'let delivered = m[0] > 0;')],
    'drop-unsettled': [('hold', 'if report["done"] == true && now.saturating_sub(o.opened_ms) > HOP_OPEN_MS {', 'if now.saturating_sub(o.opened_ms) > HOP_OPEN_MS {')],
    'paid-fee-unread': [('hold', '    if !piece_fee_is_max(row) {\n        return false;\n    }\n    let mut read = false;', '    if true {\n        return false;\n    }\n    let mut read = false;')],
    'cap-shown-as-paid': [('hold', 'let paid = if capped { p.fee_paid_atomic.clone() } else { p.fee_atomic.clone() };', 'let paid = p.fee_atomic.clone();')],
    'paid-fee-unchecked': [('hold', '    if above(&p.fee_atomic) || above(&p.fee_paid_atomic) {', '    if above(&p.fee_atomic) {')],
    'approval-no-fee': [('lib', ', each with a network fee of at most {piece_fee_atomic} wei', '')],
    'screen-fee-uncarried': [('app', '  const fee = Array.isArray(quote.pieces) ? { piece_fee_atomic: quote.piece_fee_atomic } : {};', '  const fee = {};')],
    'screen-quote-fee-unchecked': [('app', 'digits) && approvedPieceFee(q));', 'digits));')],
    'screen-flags-unchecked': [('app', '\n    && r.delivered === (r.pieces_n > 0 && r.final_n === r.pieces_n) && r.settled === (r.pending_n === 0 && r.unresolved_n === 0)\n', '\n')],
    'screen-max-unsaid': [('app', "    detail: (q.piece_fee_is_max ? 'at most ' : '') + n(q['fee_' + key])", "    detail: n(q['fee_' + key])")],
    'earn-screen-uncarried': [('app', "amount: Number(amt), piece_fee_atomic: quote.piece_fee_atomic });", "amount: Number(amt) });")],
    # Codex review of 3b2811635
    'drop-receipt-unread': [('hold', 'if report["done"] == true && now.saturating_sub(o.opened_ms) > HOP_OPEN_MS {', 'if report["settled"] == true && now.saturating_sub(o.opened_ms) > HOP_OPEN_MS {')],
    'done-ignores-fee': [('hold', '"done": settled && fee_open_n == 0,', '"done": settled,')],
    'screen-done-unchecked': [('app', '\n    && r.done === (r.settled && r.fee_open_n === 0);', ';')],
    'test-call-stale': [('hold', 'super::coin_earn_blocking("ETH".into(), 0.0, "1".into())', 'super::coin_earn_blocking("ETH".into(), 0.0)')],
}

COINS = [('ETH', 1.2345678, 'eth', 'Ether'), ('SOL', 2.345, 'sol', 'Solana'), ('ZEC', 0.567, 'zec', 'Zcash')]


def arity(text, open_at, angles=False):
    """The number of top-level arguments between the parenthesis at `open_at` and its match (string and char literals skipped;
    with `angles`, a signature's generic brackets nest too, `->` excepted)."""
    depth, i, args, seen = 0, open_at, 0, False
    while i < len(text):
        c = text[i]
        if angles and c == '<':
            depth += 1
            seen = True
        elif angles and c == '>' and text[i - 1] != '-':
            depth -= 1
        elif c == '"':
            i += 1
            while i < len(text) and text[i] != '"':
                i += 2 if text[i] == '\\' else 1
            seen = True
        elif c == "'" and re.match(r"'(\\.|[^\\'])'", text[i:i + 4]):
            i += text[i + 1:].index("'") + 1
            seen = True
        elif c in '([{':
            depth += 1
            if depth > 1:
                seen = True
        elif c in ')]}':
            depth -= 1
            if depth == 0:
                return args + (1 if seen else 0)
        elif c == ',' and depth == 1:
            args, seen = args + 1, False
        elif not c.isspace() and depth >= 1:
            seen = True
        i += 1
    return -1


def const(text, name):
    return fw.grab(text, r'^(?:pub(?:\(crate\))? )?const ' + re.escape(name) + r':[^\n]*\n', name)


def js_fn(text, name):
    """A top-level function of the page: a one-liner closes on its own line, any other at the first `}` in column 0."""
    first = fw.grab(text, r'^(?:async )?function ' + re.escape(name) + r'\([^\n]*\n', name)
    if first.rstrip().endswith('}'):
        return first
    return fw.grab(text, r'^(?:async )?function ' + re.escape(name) + r'\(.*?^}\n', name)


def rs_struct(text, name):
    """A struct with its derive line, as the revision declares it."""
    return fw.grab(text, r'^#\[derive\([^\n]*\)\]\nstruct ' + re.escape(name) + r' \{.*?^\}\n', name)


def real_row(assets, ticker):
    """The real row's decimals, USDm ledger, kind and pieces, read from bridge_assets.rs."""
    at = assets.index(f'ticker: "{ticker}"')
    row = assets[at:assets.index('\n    },', at)]
    dec = int(re.search(r'decimals: (\d+)', row).group(1))
    psm = re.search(r'psm_ledger: ([^,\n]+)', row).group(1)
    kind = re.search(r'address_kind: AddressKind::(\w+)', row).group(1)
    denoms = [int(x.replace('_', '')) for x in re.search(r'coin_denoms: \[([^\]]*)\]', row).group(1).split(',') if x.strip()]
    return dec, psm, kind, denoms


PRELUDE = r'''
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
use std::cell::RefCell;
use std::collections::BTreeMap;
pub mod liquidation {
//PRICE_SCALE
}
pub mod usdmd_node {
    pub use crate::liquidation;
    pub mod btc_tx {
//SWEEP_MIN
    }
    /// SIMULATED: the coin table (S0 reads the real rows; ledger ids are the harness's own), and NOR, a harness-only coin with no
    /// USDm ledger, to show such a coin still takes the hop
    pub mod bridge_assets {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum AddressKind { NativeRest, Monero, Ethereum, Solana, Zcash }
        pub struct BridgeCoin { pub ticker: &'static str, pub name: &'static str, pub decimals: u32, pub psm_ledger: Option<u32>,
            pub coin_ledger: u32, pub address_kind: AddressKind, pub coin_denoms: [u64; 6] }
        pub const COINS: &[BridgeCoin] = &[
//ROWS
        ];
        pub fn by_ticker(t: &str) -> Option<&'static BridgeCoin> { COINS.iter().find(|c| c.ticker == t) }
        pub fn by_coin_ledger(l: u32) -> Option<&'static BridgeCoin> { COINS.iter().find(|c| c.coin_ledger == l) }
        pub fn by_psm_ledger(l: u32) -> Option<&'static BridgeCoin> { COINS.iter().find(|c| c.psm_ledger == Some(l)) }
    }
    pub mod peg_pool {
        /// SIMULATED: a coin ledger's pieces are its row's (the real `coin_denoms` reads the same row)
        pub fn coin_denoms(coin: u32) -> &'static [u64] { crate::usdmd_node::bridge_assets::by_coin_ledger(coin).map_or(&[], |c| &c.coin_denoms[..]) }
//SPLIT
    }
    /// the custodians' own rule (peg.rs, compiled) over a ledger whose reference price and ratio are the harness's
    pub mod sol { pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000; }
    pub mod peg {
//COIN_IDS
        pub struct PegLedger;
        impl PegLedger {
            fn reference_price(&self, asset_id: u32) -> Option<u128> {
                crate::usdmd_node::bridge_assets::by_psm_ledger(asset_id).map(|c| crate::price_of(c.ticker)).filter(|p| *p > 0)
            }
            fn ledger_ratio_bps(&self, _asset_id: u32) -> Option<u32> { Some(crate::ratio() as u32) }
//PEG_METHODS
        }
    }
}
thread_local! {
    static PRICES: RefCell<BTreeMap<String, u128>> = RefCell::new(BTreeMap::new());
    static RATIO: RefCell<u64> = RefCell::new(15_000);
    static USD: RefCell<BTreeMap<&'static str, f64>> = RefCell::new(BTreeMap::new());
    pub static STORE: RefCell<Vec<SwapRec>> = RefCell::new(Vec::new());
    pub static WIRE: RefCell<Vec<(String, String, u64)>> = RefCell::new(Vec::new());
    static CALLS: RefCell<BTreeMap<&'static str, u32>> = RefCell::new(BTreeMap::new());
    pub static FAIL_SEND_AT: RefCell<Option<usize>> = RefCell::new(None);
    static NEXT: RefCell<u32> = RefCell::new(0);
    pub static NOW: RefCell<u64> = RefCell::new(1_000_000);
    /// Ether's max fee per gas (wei), and from which fee reading on (counted in GAS_READS) it rises to what
    pub static GAS: RefCell<(u128, Option<(usize, u128)>)> = RefCell::new((20_000_000_000, None));
    pub static GAS_READS: RefCell<usize> = RefCell::new(0);
    /// SOL's signature fee from which send on
    pub static SOL_FEE_AT: RefCell<Option<(usize, u64)>> = RefCell::new(None);
    /// what each record's live status read answers (`wallet_swap_status_blocking`): status, credited for good
    pub static LIVE: RefCell<BTreeMap<String, (String, bool)>> = RefCell::new(BTreeMap::new());
    /// an Ether transfer's receipt once mined: gas used, price paid per gas (None: not mined)
    pub static RECEIPT: RefCell<Option<(u64, u128)>> = RefCell::new(None);
}
/// SIMULATED: hex, as the wallet's crate decodes it
pub mod hex {
    pub fn decode(s: &str) -> Result<Vec<u8>, ()> {
        if s.len() % 2 != 0 { return Err(()); }
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2).ok_or(())?, 16).map_err(|_| ())).collect()
    }
}
/// SIMULATED: the wallet's clock
fn now_ms() -> u64 { NOW.with(|n| *n.borrow()) }
/// SIMULATED: the Buy card's live status read of one record: its status and whether the wallet holds its mint's settled note
fn wallet_swap_status_blocking(swap_id: String) -> Result<serde_json::Value, String> {
    count("status");
    let rec = STORE.with(|s| s.borrow().iter().find(|r| r.swap_id == swap_id).cloned()).ok_or("no such swap")?;
    let (status, fin) = LIVE.with(|l| l.borrow().get(&swap_id).cloned()).unwrap_or((rec.status.clone(), false));
    Ok(serde_json::json!({ "swap_id": swap_id, "status": status, "credit_final": fin }))
}
pub fn price_of(t: &str) -> u128 { PRICES.with(|p| p.borrow().get(t).copied().unwrap_or(0)) }
pub fn ratio() -> u64 { RATIO.with(|r| *r.borrow()) }
pub fn count(w: &'static str) { CALLS.with(|c| *c.borrow_mut().entry(w).or_default() += 1); }
fn calls(w: &'static str) -> u32 { CALLS.with(|c| c.borrow().get(w).copied().unwrap_or(0)) }
pub fn next_id() -> u32 { NEXT.with(|x| { let mut x = x.borrow_mut(); *x += 1; *x }) }
/// SIMULATED: the node's certified mark (`/price_marks`) at the custodians' scale
fn price_mark_for(asset: &str) -> Result<(u128, u128, u64), String> {
    let p = price_of(asset);
    if p == 0 { return Err(format!("no certified {asset} price mark on the chain yet")); }
    Ok((p, crate::liquidation::PRICE_SCALE, 1))
}
pub mod mix_client { pub fn mint_ratio_bps() -> Result<u64, String> { Ok(crate::ratio()) } }
/// SIMULATED: the swap record's fields the paths read
#[derive(Clone, Debug)]
pub struct SwapRec { pub swap_id: String, pub key_id_hex: String, pub asset: String, pub usdm_out: f64, pub deposit_address: String,
    pub status: String, pub deposit_atomic: Option<u64>, pub funded_txid: Option<String>, pub then_pay: Option<()>,
    pub coin_atomic: Option<u64>, pub unit: Option<()> }
/// SIMULATED: this seed's swap file
fn current_key_id_hex() -> Option<String> { Some("k1".into()) }
fn swaps_path_scoped() -> Option<std::path::PathBuf> { Some("swaps.json".into()) }
fn swaps_at(_p: &std::path::Path) -> Result<Vec<SwapRec>, String> { Ok(STORE.with(|s| s.borrow().clone())) }
fn read_swaps() -> Vec<SwapRec> { STORE.with(|s| s.borrow().clone()) }
fn write_swaps(list: &[SwapRec]) { STORE.with(|s| *s.borrow_mut() = list.to_vec()); }
fn commit_swap_rows(_p: &std::path::Path, rows: &[SwapRec], _x: Option<()>) -> Result<(), String> {
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        for r in rows {
            match s.iter_mut().find(|x| x.swap_id == r.swap_id) { Some(x) => *x = r.clone(), None => s.push(r.clone()) }
        }
    });
    Ok(())
}
/// SIMULATED: the Buy card's record (`buy_swap_coin` with no coin note; S1 reads the rule): a fresh address bound to its blind, the
/// deposit `deposit_atomic_for` states (the real one), awaiting its deposit
fn buy_swap_inner(asset: String, usdm_amount: f64, _dedupe: bool) -> Result<serde_json::Value, String> {
    count("record");
    let n = next_id();
    let deposit = deposit_atomic_for(&asset, usdm_amount, ratio()).ok_or("no certified price")?;
    let rec = SwapRec { swap_id: format!("SWP-{n}"), key_id_hex: "k1".into(), asset: asset.clone(), usdm_out: usdm_amount,
        deposit_address: format!("{asset}-deposit-{n}"), status: "awaiting_deposit".into(), deposit_atomic: Some(deposit), funded_txid: None,
        then_pay: None, coin_atomic: None, unit: None };
    STORE.with(|s| s.borrow_mut().push(rec));
    Ok(serde_json::json!({ "swap_id": format!("SWP-{n}"), "deposit_address": format!("{asset}-deposit-{n}"), "deposit_atomic": deposit }))
}
//LIB
pub mod holdings {
    use super::*;
    /// SIMULATED: the SAT pools (each call counted)
    pub mod defi_buy {
        fn deposit(t: &str, piece: f64) -> Result<serde_json::Value, String> {
            let row = crate::usdmd_node::bridge_assets::by_ticker(t).ok_or("no row")?;
            let n = crate::next_id();
            Ok(serde_json::json!({ "swap_id": format!("POOL-{n}"), "deposit_address": format!("pool-{n}"),
                "deposit_atomic": (piece * 10f64.powi(row.decimals as i32)).round() as u64 }))
        }
        pub fn defi_book_blocking(t: String, amount: f64, sat: f64) -> Result<serde_json::Value, String> {
            crate::count("pools");
            Ok(serde_json::json!({ "open": true, "quote_sat": 1.0, "quote_coin": 0.5 }))
        }
        pub fn buy_sat_deposit_blocking(t: String, piece: f64, _b: usize) -> Result<serde_json::Value, String> { crate::count("pools"); deposit(&t, piece) }
        pub fn swap_via_sat_deposit_blocking(t: String, piece: f64, _b: usize, _to: String, _payout: String) -> Result<serde_json::Value, String> {
            crate::count("pools");
            deposit(&t, piece)
        }
        pub fn earn_deposit_coin_via_bridge_blocking(t: String, piece: f64) -> Result<serde_json::Value, String> { crate::count("pools"); deposit(&t, piece) }
    }
    /// SIMULATED: the Monero hop's fresh address (counted)
    #[derive(Clone)]
    pub struct UsdmHop { pub index: u32, pub address: String }
    fn usdm_hop_open(_from: &str) -> Result<UsdmHop, String> { crate::count("hop"); Ok(UsdmHop { index: 7, address: "xmr-hop-7".into() }) }
    fn own_payout(to: &str) -> Result<Option<String>, String> { Ok(if to == "SAT" { None } else { Some(format!("own-{to}")) }) }
    fn coin_usd(t: &str) -> Option<f64> { crate::USD.with(|u| u.borrow().get(t).copied()) }
    /// SIMULATED: this seed's own files, in the run's folder
    fn wallet_file(name: &str) -> std::path::PathBuf { std::path::PathBuf::from(name) }
    fn sends() -> usize { crate::WIRE.with(|w| w.borrow().len()) }
    fn lost(name: &str) -> Result<(), String> {
        if crate::FAIL_SEND_AT.with(|f| *f.borrow()) == Some(sends()) { return Err(format!("{name} did not answer")); }
        Ok(())
    }
    /// SIMULATED: the person's Ether source: its fees (tip, max fee per gas, wei), rising from the send the harness names
    pub struct EthSrc;
    pub struct Receipt { pub success: bool, pub block_number: u64, pub gas_used: u64, pub effective_gas_price: u128 }
    impl EthSrc {
        pub fn fees(&self) -> Result<(u128, u128), String> { Ok((1, gas_now())) }
        /// SIMULATED: a transfer's receipt once the harness mines it (counted)
        pub fn receipt(&self, _h: &[u8; 32]) -> Result<Option<Receipt>, String> {
            crate::count("receipt");
            Ok(crate::RECEIPT.with(|r| *r.borrow()).map(|(g, p)| Receipt { success: true, block_number: 1, gas_used: g, effective_gas_price: p }))
        }
    }
    fn gas_now() -> u128 {
        let i = crate::GAS_READS.with(|r| { let mut r = r.borrow_mut(); *r += 1; *r - 1 });
        crate::GAS.with(|g| { let g = g.borrow(); match g.1 { Some((at, v)) if i >= at => v, _ => g.0 } })
    }
    fn eth_source() -> Result<EthSrc, String> { Ok(EthSrc) }
    pub struct EthRpc;
    pub struct EthPlan { pub to: String, pub value: u128, pub fee_wei: u128 }
    /// SIMULATED: an Ether transfer planned at the source's current max fee (21,000 gas), and handed to the chain
    fn eth_plan(to: &str, value: u128) -> Result<(EthRpc, EthPlan), String> {
        if value == 0 { return Err("enter an Ether amount above 0".into()); }
        Ok((EthRpc, EthPlan { to: to.to_string(), value, fee_wei: 21_000 * gas_now() }))
    }
    fn publish_eth(_rpc: EthRpc, p: EthPlan) -> Result<serde_json::Value, String> {
        lost("Ethereum")?;
        let k = sends();
        crate::WIRE.with(|w| w.borrow_mut().push(("ETH".into(), p.to, (p.value / 1_000_000_000) as u64)));
        Ok(serde_json::json!({ "txid": format!("0x{:064x}", k + 1), "sent_atomic": p.value.to_string(), "fee_atomic": p.fee_wei.to_string(), "verdict": "PUBLISHED" }))
    }
    pub struct SolRpc;
    fn sol_plan(to: &str, lamports: u64) -> Result<(SolRpc, Vec<u8>, u64), String> {
        if lamports == 0 { return Err("enter a SOL amount above 0".into()); }
        let fee = crate::SOL_FEE_AT.with(|f| match *f.borrow() { Some((at, v)) if sends() >= at => v, _ => 5_000 });
        Ok((SolRpc, to.as_bytes().to_vec(), fee))
    }
    fn publish_sol(_rpc: SolRpc, message: Vec<u8>, amount: u64, fee: u64) -> Result<serde_json::Value, String> {
        lost("Solana")?;
        let k = sends();
        crate::WIRE.with(|w| w.borrow_mut().push(("SOL".into(), String::from_utf8(message).unwrap_or_default(), amount)));
        Ok(serde_json::json!({ "txid": format!("tx-SOL-{k}"), "sent_atomic": amount.to_string(), "fee_atomic": fee.to_string(), "verdict": "PUBLISHED" }))
    }
    /// SIMULATED: Zcash's reviewed send (zec-light builds at exactly the stated fee, or refuses)
    fn zec_reviewed_send(to: String, send_atomic: String, fee_atomic: String) -> Result<serde_json::Value, String> {
        if fee_atomic != ZEC_PIECE_FEE_ZAT.to_string() { return Err("Zcash refused the fee".into()); }
        lost("Zcash")?;
        let k = sends();
        let amount: u64 = send_atomic.parse().map_err(|_| "bad amount")?;
        crate::WIRE.with(|w| w.borrow_mut().push(("ZEC".into(), to, amount)));
        Ok(serde_json::json!({ "txid": format!("{k:064x}"), "sent_atomic": send_atomic, "fee_atomic": fee_atomic, "verdict": "PUBLISHED" }))
    }
    /// SIMULATED: one transfer on the row's chain, in its atomic units, to `to` (refused when the harness says so)
    fn rung_send(row: &usdmd_node::bridge_assets::BridgeCoin, to: String, amount: f64) -> Result<serde_json::Value, String> {
        let atomic = (amount * 10f64.powi(row.decimals as i32)).round() as u64;
        let k = crate::WIRE.with(|w| w.borrow().len());
        if crate::FAIL_SEND_AT.with(|f| *f.borrow()) == Some(k) { return Err(format!("{} refused the transfer", row.name)); }
        crate::WIRE.with(|w| w.borrow_mut().push((row.ticker.to_string(), to, atomic)));
        Ok(serde_json::json!({ "txid": format!("tx-{}-{k}", row.ticker) }))
    }
//HOLD
    pub fn quote(t: &str, amount: f64, to: &str) -> Result<serde_json::Value, String> { rungs_quote(held_row(t)?, amount, to) }
//SWAP
//APPROVAL
}
//BUY
struct T { fails: u32 }
impl T {
    fn check(&mut self, name: &str, ok: bool, what: String) {
        println!("{} {name}: {what}", if ok { "PASS" } else { "FAIL" });
        if !ok { self.fails += 1; }
    }
}
fn reset(prices: &[(&str, u128)], bps: u64) {
    PRICES.with(|p| { let mut p = p.borrow_mut(); p.clear(); for (t, v) in prices { p.insert(t.to_string(), *v); } });
    RATIO.with(|r| *r.borrow_mut() = bps);
    STORE.with(|s| s.borrow_mut().clear());
    WIRE.with(|w| w.borrow_mut().clear());
    CALLS.with(|c| c.borrow_mut().clear());
    FAIL_SEND_AT.with(|f| *f.borrow_mut() = None);
    NOW.with(|n| *n.borrow_mut() = 1_000_000);
    GAS.with(|g| *g.borrow_mut() = (20_000_000_000, None));
    GAS_READS.with(|r| *r.borrow_mut() = 0);
    SOL_FEE_AT.with(|f| *f.borrow_mut() = None);
    LIVE.with(|l| l.borrow_mut().clear());
    RECEIPT.with(|r| *r.borrow_mut() = None);
    let _ = std::fs::remove_file("usdm-direct.json");
}
/// the saved orders as the file holds them (an absent file holds none)
fn saved() -> Vec<serde_json::Value> {
    std::fs::read("usdm-direct.json").ok().and_then(|b| serde_json::from_slice::<Vec<serde_json::Value>>(&b).ok()).unwrap_or_default()
}
fn set_saved(rows: &[serde_json::Value]) { std::fs::write("usdm-direct.json", serde_json::to_vec(rows).unwrap()).unwrap(); }
fn states(order: &serde_json::Value) -> Vec<String> {
    order["pieces"].as_array().map(|a| a.iter().map(|p| p["state"].as_str().unwrap_or("?").to_string()).collect()).unwrap_or_default()
}
fn quote_units(t: &str, q: &serde_json::Value) -> Vec<u64> { q["pieces"].as_array().map(|a| a.iter().map(|p| units(t, p)).collect()).unwrap_or_default() }
fn live(swap_id: &str, status: &str, fin: bool) { LIVE.with(|l| { l.borrow_mut().insert(swap_id.to_string(), (status.to_string(), fin)); }); }
/// the first report reopening shows for a coin (None when it shows none or refuses)
fn reopened(t: &str) -> Option<serde_json::Value> { holdings::reopen(t).ok().and_then(|r| r["swaps"].as_array().and_then(|a| a.first().cloned())) }
fn same_amounts(a: &serde_json::Value, b: &serde_json::Value, k: &str) -> bool {
    ["submitted_n", "uncertain_n", "not_sent_n", "pieces_n"].iter().all(|f| a[*f] == b[*f] && !a[*f].is_null())
        && ["submitted", "uncertain", "not_sent"].iter().all(|s| a[format!("{s}_{k}")] == b[format!("{s}_{k}")] && !a[format!("{s}_{k}")].is_null())
}
fn row(t: &str) -> &'static usdmd_node::bridge_assets::BridgeCoin { usdmd_node::bridge_assets::by_ticker(t).unwrap() }
/// the custodians' verdict on a mint against a stated deposit (peg.rs, compiled)
fn covered(t: &str, deposit: u64, mint: u64) -> bool {
    usdmd_node::peg::PegLedger.mint_is_covered_by_priced_deposit(row(t).psm_ledger.unwrap(), u128::from(deposit), u128::from(mint))
}
/// the most USDm (atomic) a stated deposit carries, found by the custodians' rule alone (a search, never the wallet's formula)
fn most_covered(t: &str, deposit: u64) -> u64 {
    let (mut lo, mut hi) = (0u64, 1u64 << 62);
    while lo < hi { let mid = lo + (hi - lo + 1) / 2; if covered(t, deposit, mid) { lo = mid } else { hi = mid - 1 } }
    lo
}
fn atom(v: &serde_json::Value) -> u64 { (v.as_f64().unwrap_or(-1.0) * 1e8).round() as u64 }
fn units(t: &str, v: &serde_json::Value) -> u64 { (v.as_f64().unwrap_or(-1.0) * 10f64.powi(row(t).decimals as i32)).round() as u64 }
fn wire() -> Vec<(String, String, u64)> { WIRE.with(|w| w.borrow().clone()) }
fn store() -> Vec<SwapRec> { STORE.with(|s| s.borrow().clone()) }
fn wire_pay(t: &'static str) -> impl FnOnce(&str, u64) -> Result<String, String> {
    move |addr, exact| { WIRE.with(|w| w.borrow_mut().push((t.to_string(), addr.to_string(), exact))); Ok(format!("tx-{t}")) }
}
const NORMAL: &[(&str, u128)] = &[("BTC", 100_000_000_000), ("XMR", 15_000), ("ETH", 300_000_000), ("SOL", 15_000_000), ("ZEC", 40_000_000)];
fn main() {
    let mut t = T { fails: 0 };
    USD.with(|u| { let mut u = u.borrow_mut(); for (k, v) in [("ETH", 3000.0), ("SOL", 150.0), ("ZEC", 40.0), ("XMR", 150.0), ("NOR", 1.0)] { u.insert(k, v); } });
//S
    let cases: [(&'static str, f64, &str, &str); 3] = [("ETH", 1.2345678, "eth", "Ether"), ("SOL", 2.345, "sol", "Solana"), ("ZEC", 0.567, "zec", "Zcash")];
    for (c, amt, k, name) in cases {
        // D1
        reset(NORMAL, 15_000);
        let q = holdings::quote(c, amt, "USDm");
        let (asked, hops, recs) = (calls("pools"), calls("hop"), calls("record"));
        let ok1 = match &q {
            Ok(q) => {
                let pieces: Vec<u64> = q["pieces"].as_array().map(|a| a.iter().map(|p| units(c, p)).collect()).unwrap_or_default();
                let most: u64 = pieces.iter().map(|p| most_covered(c, *p)).sum();
                let fee: u64 = pieces.iter().map(|p| most_covered(c, *p) * 10 / 10_000).sum();
                let ok = !pieces.is_empty() && atom(&q["receive_usdm"]) == most && q["via"] == format!("{name}'s own reserve")
                    && q.get("via_coin").is_none() && q.get("app_fee_usd").is_none() && atom(&q["cash_in_fee_usd"]) == fee
                    && asked == 0 && hops == 0 && recs == 0 && store().is_empty() && wire().is_empty();
                println!("JSON {c} quote {q}");
                t.check(&format!("D1-{c}"), ok, format!("{amt} {c} to USDm: {} pieces, {} USDm (the custodians' most for every piece: {}), via {}, cash-in fee {} (want {}), pools' fee {}, pools asked {asked}, hop {hops}, records {recs}",
                    pieces.len(), q["receive_usdm"], most as f64 / 1e8, q["via"], q["cash_in_fee_usd"], fee as f64 / 1e8, q.get("app_fee_usd").map_or("none".into(), |v| v.to_string())));
                ok
            }
            Err(e) => { t.check(&format!("D1-{c}"), false, format!("{amt} {c} to USDm refused: {e}")); false }
        };
        // D2
        let qv = q.clone().unwrap_or_default();
        CALLS.with(|x| x.borrow_mut().clear());
        let r = holdings::swap(c, amt, "USDm");
        let (asked, hops) = (calls("pools"), calls("hop"));
        match &r {
            Ok(r) => {
                println!("JSON {c} receipt {r}");
                let pieces: Vec<u64> = qv["pieces"].as_array().map(|a| a.iter().map(|p| units(c, p)).collect()).unwrap_or_default();
                let (w, s) = (wire(), store());
                let rp = r["pieces"].as_array().cloned().unwrap_or_default();
                let every = pieces.len() == w.len() && w.len() == s.len() && rp.len() == w.len() && (0..w.len()).all(|i| {
                    w[i].2 == pieces[i] && w[i].1 == s[i].deposit_address && s[i].deposit_atomic == Some(pieces[i])
                        && s[i].funded_txid.as_deref() == rp[i]["txid"].as_str() && rp[i]["piece"] == qv["pieces"][i]
                        && rp[i]["swap_id"].as_str() == Some(s[i].swap_id.as_str())
                        && covered(c, pieces[i], atom(&rp[i]["usdm"])) && atom(&rp[i]["usdm"]) == most_covered(c, pieces[i])
                });
                let distinct = s.iter().map(|x| &x.deposit_address).collect::<std::collections::BTreeSet<_>>().len() == s.len();
                let minted: u64 = rp.iter().map(|p| atom(&p["usdm"])).sum();
                let kept = r[format!("kept_{k}")] == qv[format!("kept_{k}")];
                t.check(&format!("D2-{c}"), every && distinct && kept && minted == atom(&qv["receive_usdm"]) && asked == 0 && hops == 0,
                    format!("{} records, each stating its whole piece, {} sends of exactly the pieces {:?}, distinct addresses {distinct}, receipt pieces the quote's {every}, kept the quote's {kept}, minted {} = quoted {}, pools asked {asked}, hop {hops}",
                        s.len(), w.len(), w.iter().map(|x| x.2).collect::<Vec<_>>(), minted as f64 / 1e8, qv["receive_usdm"]));
            }
            Err(e) => t.check(&format!("D2-{c}"), false, format!("the swap refused: {e}")),
        }
        // the SAT quote the screen reads (U2)
        reset(NORMAL, 15_000);
        if let Ok(qs) = holdings::quote(c, amt, "SAT") { println!("JSON {c} sat {qs}"); }
        let _ = ok1;
    }
    // D3
    let (mut cases_run, mut odd, mut refused, mut bad) = (0u32, 0u32, 0u32, Vec::new());
    for c in ["ETH", "SOL", "ZEC"] {
        let r = row(c);
        let unit = 10f64.powi(r.decimals as i32);
        let amount = r.coin_denoms.iter().sum::<u64>() as f64 / unit;
        for u in [0.31f64, 0.7, 1.0, 1.3, 2.2, 15.0, 300.0] {
            for bps in [10_000u64, 15_000, 20_000, 25_000, 30_000] {
                let price = (u * 1e6).round() as u128;
                reset(&[(c, price)], bps);
                let least = *r.coin_denoms.iter().min().unwrap();
                let res = holdings::swap(c, amount, "USDm");
                cases_run += 1;
                if most_covered(c, least) == 0 {
                    // a piece that mints nothing refuses the whole swap before anything is recorded or sent
                    if res.is_ok() || !wire().is_empty() || !store().is_empty() { bad.push(format!("{c} u={u} {bps}: a piece mints nothing yet {:?}", res.as_ref().map(|_| "sent"))); }
                    refused += 1;
                    continue;
                }
                let (w, s) = (wire(), store());
                let mut pieces: Vec<u64> = r.coin_denoms.to_vec();
                pieces.sort_unstable_by(|a, b| b.cmp(a));
                if res.is_err() || w.len() != pieces.len() || s.len() != pieces.len() {
                    bad.push(format!("{c} u={u} {bps}: {:?}, {} sends", res.err(), w.len()));
                    continue;
                }
                for (i, p) in pieces.iter().enumerate() {
                    let m = (s[i].usdm_out * 1e8).round() as u64;
                    if deposit_units_at(u128::from(m), bps, price, crate::liquidation::PRICE_SCALE).is_some_and(|d| d < *p) { odd += 1; }
                    if w[i].2 != *p || s[i].deposit_atomic != Some(*p) || !covered(c, *p, m) || m != most_covered(c, *p) {
                        bad.push(format!("{c} u={u} {bps} piece {p}: sent {}, stated {:?}, mint {m}, most {}", w[i].2, s[i].deposit_atomic, most_covered(c, *p)));
                    }
                }
            }
        }
    }
    t.check("D3", bad.is_empty() && odd > 0, format!("{cases_run} swaps of one piece of every size ({refused} refused whole, a piece minting nothing): every piece sent and stated whole, covered, the most; {odd} pieces whose most needs fewer units (CALIBRATION > 0); {} wrong{}",
        bad.len(), bad.first().map_or(String::new(), |b| format!(", first: {b}"))));
    // D4: approved at the usual price, the price falls before the swap starts (the swap's own plan refuses, not only the quote)
    reset(NORMAL, 15_000);
    let fee4 = holdings::quote("ETH", 1.001, "USDm").ok().and_then(|q| q["piece_fee_atomic"].as_str().map(str::to_string)).unwrap_or_default();
    reset(&[("ETH", 1)], 15_000);
    let big = most_covered("ETH", 1_000_000_000);
    let d4 = holdings::swap_at("ETH", 1.001, "USDm", &fee4);
    t.check("D4", big > 0 && most_covered("ETH", 1_000_000) == 0 && d4.as_ref().is_err_and(|e| e.contains("mints no USDm")) && wire().is_empty() && calls("record") == 0,
        format!("1.001 ETH at a price where 1 ETH mints {big} atoms and 0.001 ETH none: {:?}, {} sent, {} recorded", d4.as_ref().map(|_| "PUBLISHED"), wire().len(), calls("record")));
    // D5
    reset(&[("SOL", 310_000)], 15_000);
    FAIL_SEND_AT.with(|f| *f.borrow_mut() = Some(1));
    let d5 = holdings::swap("SOL", 1.1, "USDm");
    let (w, s) = (wire(), store());
    let second = s.get(1).cloned();
    let short = deposit_units_at(u128::from(most_covered("SOL", 100_000_000)), 15_000, 310_000, crate::liquidation::PRICE_SCALE).unwrap_or(0);
    let told = d5.as_ref().is_ok_and(|r| r["verdict"] == "PARTIAL" && r["submitted_n"] == 1 && r["uncertain_n"] == 1 && r["not_sent_n"] == 0);
    t.check("D5", told && w.len() == 1 && w[0].2 == 1_000_000_000 && s.first().is_some_and(|x| x.funded_txid.is_some())
        && second.as_ref().is_some_and(|x| x.funded_txid.is_none() && x.status == "awaiting_deposit" && x.deposit_atomic == Some(100_000_000)) && short < 100_000_000,
        format!("1.1 SOL, the second transfer's answer lost: reply {} (wants PARTIAL, 1 submitted, 1 uncertain); {} sent; the open record states {:?} (whole piece 100000000; the most it covers needs only {short}, CALIBRATION)",
            d5.as_ref().map_or_else(|e| format!("error {e:?}"), |r| format!("{} {}/{}/{}", r["verdict"], r["submitted_n"], r["uncertain_n"], r["not_sent_n"])), w.len(), second.map(|x| x.deposit_atomic)));
    // P1
    reset(NORMAL, 15_000);
    let pq = holdings::quote("ETH", 1.2345678, "USDm").unwrap_or_default();
    let pu = quote_units("ETH", &pq);
    // the swap reads the fee for its order, then once per piece: from the fourth reading on (the third piece) it is higher
    GAS.with(|g| g.borrow_mut().1 = Some((GAS_READS.with(|r| *r.borrow()) + 3, 40_000_000_000)));
    let p1 = holdings::swap("ETH", 1.2345678, "USDm");
    let (w, s, sv) = (wire(), store(), saved());
    let order_states = sv.first().map(states).unwrap_or_default();
    let p1_reopen = reopened("ETH");
    let ok1 = pu.len() >= 4 && p1.as_ref().is_ok_and(|r| {
        println!("JSON ETH partial {r}");
        println!("JSON ETH pquote {pq}");
        r["verdict"] == "PARTIAL" && r["submitted_n"] == 2 && r["uncertain_n"] == 0 && r["not_sent_n"] == pu.len() - 2
            && units("ETH", &r["submitted_eth"]) == pu[0] + pu[1] && units("ETH", &r["not_sent_eth"]) == pu[2..].iter().sum::<u64>()
            && r["stopped"].as_str().is_some_and(|x| x.contains("network fee rose"))
            && p1_reopen.as_ref().is_some_and(|o| same_amounts(o, r, "eth"))
    }) && w.len() == 2 && s.len() == 3 && s[2].status == "cancelled" && s[2].funded_txid.is_none()
        && order_states.len() == pu.len() && order_states[..2] == ["sent", "sent"] && order_states[2..].iter().all(|x| x == "planned");
    t.check("P1", ok1, format!("{} ETH pieces, the fee rising at the third: reply {}; {} sent; third record {:?}; saved order {:?}; reopening reads the same amounts {}",
        pu.len(), p1.as_ref().map_or_else(|e| format!("error {e:?}"), |r| format!("{} {}/{}/{} stopped {:?}", r["verdict"], r["submitted_n"], r["uncertain_n"], r["not_sent_n"], r["stopped"])),
        w.len(), s.get(2).map(|x| x.status.clone()), order_states, p1.as_ref().ok().zip(p1_reopen.as_ref()).is_some_and(|(r, o)| same_amounts(o, r, "eth"))));
    // R1 (the P1 swap, after the runner minted both pieces and one is credited for good)
    if s.len() >= 2 {
        live(&s[0].swap_id, "minted", true);
        live(&s[1].swap_id, "minted", false);
    }
    let r1 = reopened("ETH");
    let ok_r1 = r1.as_ref().is_some_and(|o| {
        println!("JSON ETH reopen {o}");
        o["submitted_n"] == 2 && o["final_n"] == 1 && o["pending_n"] == 1 && o["mismatches"] == 0 && o["settled"] == false && o["delivered"] == false
            && atom(&o["usdm_final"]) == atom(&serde_json::json!(s[0].usdm_out)) && atom(&o["usdm_submitted"]) == atom(&serde_json::json!(s[0].usdm_out + s[1].usdm_out))
            && o["pieces"][0]["final"] == true && o["pieces"][1]["final"] == false && o["pieces"][1]["minted"] == true
    });
    t.check("R1", ok_r1, format!("reopened after both minted, one credited for good: {}", r1.as_ref().map_or("nothing shown".into(), |o| format!(
        "{} submitted, {} final ({} of {} USDm), {} pending, {} differ, settled {}, delivered {}", o["submitted_n"], o["final_n"], o["usdm_final"], o["usdm_submitted"],
        o["pending_n"], o["mismatches"], o["settled"], o["delivered"]))));
    // R2 (each submitted piece against its order)
    let base = (store(), saved());
    if base.1.is_empty() || base.0.len() < 2 {
        for c in ["R2", "R3", "R4", "R6"] { t.check(c, false, format!("no saved order of the stopped swap to reconcile ({} saved, {} records)", base.1.len(), base.0.len())); }
    } else {
    let differs = |what: &str| -> (bool, String) {
        let o = reopened("ETH");
        let why = o.as_ref().map(|o| o["pieces"].as_array().cloned().unwrap_or_default().iter().map(|p| p["why"].as_str().unwrap_or("").to_string()).collect::<Vec<_>>().join(" | ")).unwrap_or_default();
        let ok = o.as_ref().is_some_and(|o| o["mismatches"] == 1 && o["final_n"] == 0) && why.contains(what);
        (ok, why)
    };
    STORE.with(|x| x.borrow_mut()[0].deposit_atomic = Some(pu[0] - 1));
    let a = differs("another deposit");
    if let Some(o) = reopened("ETH") { println!("JSON ETH reopen_wrong {o}"); }
    STORE.with(|x| *x.borrow_mut() = base.0.clone());
    STORE.with(|x| x.borrow_mut()[0].funded_txid = Some("tx-elsewhere".into()));
    let b = differs("another payment");
    STORE.with(|x| *x.borrow_mut() = base.0.clone());
    let mut tampered = base.1.clone();
    let ceiling: u128 = tampered[0]["fee_ceiling"].as_str().and_then(|c| c.parse().ok()).unwrap_or(0);
    tampered[0]["pieces"][0]["fee_atomic"] = serde_json::json!((ceiling + 1).to_string());
    set_saved(&tampered);
    let c = differs("network fee is above");
    let mut tampered = base.1.clone();
    tampered[0]["pieces"][0]["sent_atomic"] = serde_json::json!((u128::from(pu[0]) * 1_000_000_000 - 1).to_string());
    set_saved(&tampered);
    let d = differs("another amount");
    set_saved(&base.1);
    t.check("R2", a.0 && b.0 && c.0 && d.0 && ceiling > 0, format!("the first piece (credited for good) checked against its order: record states another deposit {} ({}); names another payment {}; fee above the order's {}; another amount sent {}",
        a.0, a.1, b.0, c.0, d.0));
    // R3 (a save lost after the payment left)
    let mut lost_save = base.1.clone();
    lost_save[0]["pieces"][0]["state"] = serde_json::json!("sending");
    lost_save[0]["pieces"][0]["txid"] = serde_json::Value::Null;
    set_saved(&lost_save);
    let r3 = reopened("ETH");
    let ok_r3 = r3.as_ref().is_some_and(|o| o["pieces"][0]["state"] == "submitted" && o["pieces"][0]["txid"].as_str() == base.0[0].funded_txid.as_deref() && o["uncertain_n"] == 0);
    set_saved(&base.1);
    t.check("R3", ok_r3, format!("the order still says `sending` with no transaction: reopening shows {:?} with the record's payment {:?}",
        r3.as_ref().map(|o| o["pieces"][0]["state"].clone()), r3.as_ref().map(|o| o["pieces"][0]["txid"].clone())));
    // R4 (every piece credited and mined, its receipt readable: shown until three days after it opened, then dropped; an unread
    // receipt keeps it, O6)
    let mut whole = base.1.clone();
    for i in 2..pu.len() { whole[0]["pieces"][i]["state"] = serde_json::json!("planned"); }
    set_saved(&whole);
    live(&s[1].swap_id, "minted", true);
    RECEIPT.with(|r| *r.borrow_mut() = Some((21_000, 12_000_000_000)));
    NOW.with(|n| *n.borrow_mut() += 86_400_000);
    let day = reopened("ETH");
    NOW.with(|n| *n.borrow_mut() += 3 * 86_400_000);
    let later = holdings::reopen("ETH");
    RECEIPT.with(|r| *r.borrow_mut() = None);
    let ok_r4 = day.as_ref().is_some_and(|o| o["settled"] == true && o["final_n"] == 2) && later.as_ref().is_ok_and(|r| r["swaps"].as_array().is_some_and(|a| a.is_empty())) && saved().is_empty();
    t.check("R4", ok_r4, format!("every submitted piece credited, the rest never sent: a day on shown, settled {:?}; four days on: {:?}, saved orders left {}",
        day.as_ref().map(|o| o["settled"].clone()), later.as_ref().map(|r| r["swaps"].as_array().map_or(0, |a| a.len())), saved().len()));
    // R6 (a paid fee above the approved figure)
    NOW.with(|n| *n.borrow_mut() = 1_000_000);
    STORE.with(|x| *x.borrow_mut() = base.0.clone());
    LIVE.with(|l| l.borrow_mut().clear());
    let mut paid_over = base.1.clone();
    let ceiling: u128 = paid_over[0]["fee_ceiling"].as_str().and_then(|c| c.parse().ok()).unwrap_or(0);
    paid_over[0]["pieces"][0]["fee_paid_atomic"] = serde_json::json!((ceiling + 1).to_string());
    set_saved(&paid_over);
    let r6 = reopened("ETH");
    let ok_r6 = ceiling > 0 && r6.as_ref().is_some_and(|o| o["mismatches"] == 1 && o["pieces"][0]["why"].as_str().is_some_and(|w| w.contains("network fee is above")));
    set_saved(&base.1);
    t.check("R6", ok_r6, format!("a piece whose receipt says it paid one wei over the approved figure: {:?}", r6.as_ref().map(|o| (o["mismatches"].clone(), o["pieces"][0]["why"].clone()))));
    }
    // P2
    reset(NORMAL, 15_000);
    let sq = holdings::quote("SOL", 2.345, "USDm").unwrap_or_default();
    let su = quote_units("SOL", &sq);
    FAIL_SEND_AT.with(|f| *f.borrow_mut() = Some(1));
    let p2 = holdings::swap("SOL", 2.345, "USDm");
    let (w, s, sv) = (wire(), store(), saved());
    let order_states = sv.first().map(states).unwrap_or_default();
    let ok2 = su.len() >= 3 && p2.as_ref().is_ok_and(|r| {
        println!("JSON SOL partial {r}");
        println!("JSON SOL pquote {sq}");
        r["verdict"] == "PARTIAL" && r["submitted_n"] == 1 && r["uncertain_n"] == 1 && r["not_sent_n"] == su.len() - 2
            && units("SOL", &r["uncertain_sol"]) == su[1] && units("SOL", &r["not_sent_sol"]) == su[2..].iter().sum::<u64>()
    }) && w.len() == 1 && s.len() == 2 && s[1].status == "awaiting_deposit" && s[1].funded_txid.is_none() && s[1].deposit_atomic == Some(su[1])
        && order_states.len() == su.len() && order_states[..2] == ["sent", "sending"] && order_states[2..].iter().all(|x| x == "planned");
    t.check("P2", ok2, format!("{} SOL pieces, the second's answer lost: reply {}; {} sent; second record {:?}; saved order {:?}", su.len(),
        p2.as_ref().map_or_else(|e| format!("error {e:?}"), |r| format!("{} {}/{}/{}", r["verdict"], r["submitted_n"], r["uncertain_n"], r["not_sent_n"])),
        w.len(), s.get(1).map(|x| (x.status.clone(), x.funded_txid.clone())), order_states));
    // P3
    reset(NORMAL, 15_000);
    // higher from the second reading on: after the order read it, before the first piece
    GAS.with(|g| g.borrow_mut().1 = Some((1, 40_000_000_000)));
    let p3 = holdings::swap("ETH", 1.2345678, "USDm");
    let s = store();
    t.check("P3", p3.as_ref().is_err_and(|e| e.contains("network fee rose")) && wire().is_empty() && s.len() == 1 && s[0].status == "cancelled" && saved().is_empty(),
        format!("the fee rising before the first piece: {:?}; {} sent; records {:?}; saved orders left {}",
            p3.as_ref().map(|r| r["verdict"].clone()), wire().len(), s.iter().map(|x| x.status.clone()).collect::<Vec<_>>(), saved().len()));
    // R5 (a complete swap's saved order)
    let mut r5 = Vec::new();
    for (c, amt, k, _) in cases {
        reset(NORMAL, 15_000);
        let q = holdings::quote(c, amt, "USDm").unwrap_or_default();
        let qu = quote_units(c, &q);
        let done = holdings::swap(c, amt, "USDm");
        let order = saved().first().cloned().unwrap_or_default();
        let ceiling: u128 = order["fee_ceiling"].as_str().and_then(|x| x.parse().ok()).unwrap_or(0);
        let scale: u128 = if c == "ETH" { 1_000_000_000 } else { 1 };
        let pieces = order["pieces"].as_array().cloned().unwrap_or_default();
        let fees_ok = pieces.len() == qu.len() && pieces.iter().zip(&qu).all(|(p, u)| p["state"] == "sent" && p["units"] == *u
            && p["sent_atomic"].as_str() == Some(&(u128::from(*u) * scale).to_string())
            && p["fee_atomic"].as_str().and_then(|f| f.parse::<u128>().ok()).is_some_and(|f| f <= ceiling && f > 0));
        let o = reopened(c);
        r5.push((c, done.as_ref().is_ok_and(|r| r["verdict"] == "PUBLISHED") && fees_ok && ceiling > 0
            && o.as_ref().is_some_and(|o| o["submitted_n"] == qu.len() && o["uncertain_n"] == 0 && o["not_sent_n"] == 0 && o["mismatches"] == 0 && units(c, &o[format!("submitted_{k}")]) == qu.iter().sum::<u64>())));
    }
    t.check("R5", r5.iter().all(|x| x.1), format!("a complete swap's saved order, every piece sent whole at a fee no higher than the order's and reopened as submitted: {r5:?}"));
    // F1 (Codex review of 786501c2b): the fee the person approved bounds every piece, whatever the chain's fee is when the swap starts
    let mut f1 = Vec::new();
    for (c, amt, to) in [("ETH", 1.2345678, "USDm"), ("ETH", 1.2345678, "SAT"), ("SOL", 2.345, "SAT")] {
        reset(NORMAL, 15_000);
        let q = holdings::quote(c, amt, to).unwrap_or_default();
        let fee = q["piece_fee_atomic"].as_str().unwrap_or("").to_string();
        // the chain's fee rises after the confirmation, before the swap: from the next reading on (Ether), from the first send (SOL)
        GAS.with(|g| g.borrow_mut().1 = Some((GAS_READS.with(|r| *r.borrow()), 30_000_000_000)));
        SOL_FEE_AT.with(|f| *f.borrow_mut() = Some((0, 6_000)));
        let r = holdings::swap_at(c, amt, to, &fee);
        let ok = !fee.is_empty() && r.as_ref().is_err_and(|e| e.contains("network fee rose")) && wire().is_empty() && saved().is_empty()
            && store().iter().all(|x| x.status == "cancelled" && x.funded_txid.is_none());
        f1.push((c, to, ok, r.as_ref().map(|r| r["verdict"].clone()).map_err(|e| e.clone()), wire().len()));
    }
    t.check("F1", f1.iter().all(|x| x.2), format!("the fee rising after the person approved it (Ether 20 to 30 gwei, SOL 5,000 to 6,000 lamports): every piece refused before it is sent, nothing saved, any record it opened closed: {f1:?}"));
    // E1: Earn's deposit from a held coin carries the fee the person approved
    let mut e1 = Vec::new();
    for (c, amt) in [("ETH", 1.2345678), ("SOL", 2.345), ("ZEC", 0.567)] {
        reset(NORMAL, 15_000);
        let q = holdings::earn_quote(c, amt);
        let fee = q.as_ref().ok().and_then(|q| q["piece_fee_atomic"].as_str().map(str::to_string)).unwrap_or_default();
        let pieces: Vec<u64> = q.as_ref().ok().and_then(|q| q["pieces"].as_array().cloned()).unwrap_or_default().iter().map(|p| units(c, p)).collect();
        let done = holdings::earn(c, amt, &fee);
        let sent: Vec<u64> = wire().iter().map(|w| w.2).collect();
        let whole = done.is_ok() && !pieces.is_empty() && sent == pieces;
        reset(NORMAL, 15_000);
        let _ = holdings::earn_quote(c, amt);
        GAS.with(|g| g.borrow_mut().1 = Some((GAS_READS.with(|r| *r.borrow()), 30_000_000_000)));
        SOL_FEE_AT.with(|f| *f.borrow_mut() = Some((0, 6_000)));
        // Zcash's fee is fixed: a figure other than its own is what is refused there
        let rose = holdings::earn(c, amt, if c == "ZEC" { "9999" } else { fee.as_str() });
        let refused = rose.is_err() && wire().is_empty();
        let max = q.as_ref().ok().map(|q| q["piece_fee_is_max"].clone());
        e1.push((c, whole, refused, max == Some(serde_json::json!(c == "ETH")), done.err(), rose.err()));
    }
    t.check("E1", e1.iter().all(|x| x.1 && x.2 && x.3), format!("Earn from a held coin (coin, every piece sent whole at the approved fee, a higher fee never paid, a maximum for Ether only, errors): {e1:?}"));
    // F4: Ether's figure is a maximum until the piece is mined, then what its receipt says it paid, read once and kept
    reset(NORMAL, 15_000);
    let q4 = holdings::quote("ETH", 1.2345678, "USDm").unwrap_or_default();
    let n4 = quote_units("ETH", &q4).len();
    let _ = holdings::swap("ETH", 1.2345678, "USDm");
    let (cap, paid_wei) = (21_000u128 * 20_000_000_000, 21_000u128 * 12_000_000_000);
    let unmined = reopened("ETH");
    if let Some(o) = &unmined { println!("JSON ETH reopen_unmined {o}"); }
    RECEIPT.with(|r| *r.borrow_mut() = Some((21_000, 12_000_000_000)));
    let paid = reopened("ETH");
    if let Some(o) = &paid { println!("JSON ETH reopen_paid {o}"); }
    let reads = calls("receipt");
    let _ = reopened("ETH");
    let reads_again = calls("receipt") - reads;
    let kept = saved().first().is_some_and(|o| o["pieces"].as_array().is_some_and(|a| !a.is_empty() && a.iter().all(|p| p["fee_paid_atomic"].as_str() == Some(paid_wei.to_string().as_str()))));
    let each = |o: &serde_json::Value, f: &dyn Fn(&serde_json::Value) -> bool| o["pieces"].as_array().is_some_and(|a| !a.is_empty() && a.iter().all(|p| f(p)));
    let ok4 = n4 > 0
        && unmined.as_ref().is_some_and(|o| o["fee_is_max"] == true && o["fee_open_n"] == n4
            && each(o, &|p| p["fee_atomic"].is_null() && p["fee_max_atomic"].as_str() == Some(cap.to_string().as_str())))
        && paid.as_ref().is_some_and(|o| o["fee_open_n"] == 0 && (o["fee_paid_eth"].as_f64().unwrap_or(-1.0) - n4 as f64 * paid_wei as f64 / 1e18).abs() < 1e-12
            && each(o, &|p| p["fee_atomic"].as_str() == Some(paid_wei.to_string().as_str()) && p["fee_max_atomic"].as_str() == Some(cap.to_string().as_str())))
        && kept && reads > 0 && reads_again == 0;
    reset(NORMAL, 15_000);
    let sol_max = holdings::quote("SOL", 2.345, "USDm").map(|q| q["piece_fee_is_max"] == false).unwrap_or(false);
    let _ = holdings::swap("SOL", 2.345, "USDm");
    let sol = reopened("SOL");
    let ok4s = sol_max && sol.as_ref().is_some_and(|o| o["fee_is_max"] == false && o["fee_open_n"] == 0 && each(o, &|p| p["fee_atomic"] == "5000" && p["fee_max_atomic"].is_null()));
    t.check("F4", ok4 && ok4s && q4["piece_fee_is_max"] == true, format!("Ether {n4} pieces: before mining {:?}; after (12 gwei paid of a 20 gwei maximum) {:?}; kept in the order {kept}; receipts read {reads}, then {reads_again} more; SOL's fee the fee itself {ok4s}",
        unmined.as_ref().map(|o| (o["fee_open_n"].clone(), o["pieces"][0]["fee_atomic"].clone(), o["pieces"][0]["fee_max_atomic"].clone())),
        paid.as_ref().map(|o| (o["fee_open_n"].clone(), o["fee_paid_eth"].clone(), o["pieces"][0]["fee_atomic"].clone()))));
    // O1-O5: where each piece ends, from one complete Ether swap whose order and records are then set to each case
    reset(NORMAL, 15_000);
    let _ = holdings::swap("ETH", 1.2345678, "USDm");
    let (os, ov) = (store(), saved());
    if ov.is_empty() || os.len() < 3 {
        for c in ["O1", "O2", "O3", "O4", "O5", "O6"] { t.check(c, false, format!("no complete swap to set ({} saved, {} records)", ov.len(), os.len())); }
    } else {
    let n = os.len();
    let case = |name: &str, order: &serde_json::Value, recs: &[SwapRec], lives: &[(usize, &str, bool)]| -> Option<serde_json::Value> {
        set_saved(std::slice::from_ref(order));
        STORE.with(|x| *x.borrow_mut() = recs.to_vec());
        LIVE.with(|l| l.borrow_mut().clear());
        for (i, st, fin) in lives { live(&recs[*i].swap_id, st, *fin); }
        let o = reopened("ETH");
        if let Some(o) = &o { println!("JSON ETH {name} {o}"); }
        o
    };
    // O5: every piece final
    let all: Vec<(usize, &str, bool)> = (0..n).map(|i| (i, "minted", true)).collect();
    let o5 = case("o5", &ov[0], &os, &all);
    t.check("O5", o5.as_ref().is_some_and(|o| o["delivered"] == true && o["settled"] == true && o["final_n"] == n), format!("every piece final: {:?}",
        o5.as_ref().map(|o| (o["delivered"].clone(), o["settled"].clone(), o["final_n"].clone()))));
    // O1: the first piece final, the rest never sent
    let mut one = ov[0].clone();
    for i in 1..n { one["pieces"][i]["state"] = serde_json::json!("planned"); one["pieces"][i]["txid"] = serde_json::Value::Null; }
    let o1 = case("o1", &one, &os, &[(0, "minted", true)]);
    t.check("O1", o1.as_ref().is_some_and(|o| o["delivered"] == false && o["settled"] == true && o["final_n"] == 1 && o["not_sent_n"] == n - 1),
        format!("one final, {} never sent: {:?}", n - 1, o1.as_ref().map(|o| (o["delivered"].clone(), o["settled"].clone(), o["final_n"].clone(), o["not_sent_n"].clone()))));
    // O2: the second piece's answer lost and its record cancelled with nothing minted; four days on it is still shown and kept
    let mut lost = one.clone();
    lost["pieces"][1]["state"] = serde_json::json!("sending");
    let mut recs = os.clone();
    recs[1].status = "cancelled".into();
    recs[1].funded_txid = None;
    let o2 = case("o2", &lost, &recs, &[(0, "minted", true)]);
    NOW.with(|t| *t.borrow_mut() += 4 * 86_400_000);
    let o2_later = reopened("ETH");
    NOW.with(|t| *t.borrow_mut() = 1_000_000);
    t.check("O2", o2.as_ref().is_some_and(|o| o["unresolved_n"] == 1 && o["settled"] == false && o["pieces"][1]["outcome"] == "unresolved"
            && o["pieces"][1]["why"].as_str().is_some_and(|w| w.contains("deposit record closed")))
        && o2_later.as_ref().is_some_and(|o| o["unresolved_n"] == 1) && !saved().is_empty(),
        format!("an uncertain piece whose record closed: {:?}; four days on still shown {}, kept {}",
            o2.as_ref().map(|o| (o["unresolved_n"].clone(), o["settled"].clone(), o["pieces"][1]["why"].clone())), o2_later.is_some(), !saved().is_empty()));
    // O3: the second piece sent and its record cancelled with nothing minted
    let mut sent = one.clone();
    sent["pieces"][1] = ov[0]["pieces"][1].clone();
    let mut recs = os.clone();
    recs[1].status = "cancelled".into();
    let o3 = case("o3", &sent, &recs, &[(0, "minted", true)]);
    t.check("O3", o3.as_ref().is_some_and(|o| o["unresolved_n"] == 1 && o["settled"] == false && o["pieces"][1]["outcome"] == "unresolved"
            && o["pieces"][1]["why"].as_str().is_some_and(|w| w.contains("it was sent"))),
        format!("a sent piece whose record closed with nothing minted: {:?}", o3.as_ref().map(|o| (o["unresolved_n"].clone(), o["pieces"][1]["outcome"].clone(), o["pieces"][1]["why"].clone()))));
    // O4: the second piece's coins came back
    let mut recs = os.clone();
    recs[1].status = "reclaimed".into();
    recs[1].funded_txid = None;
    let o4 = case("o4", &lost, &recs, &[(0, "minted", true)]);
    t.check("O4", o4.as_ref().is_some_and(|o| o["recovered_n"] == 1 && o["settled"] == true && o["delivered"] == false && o["pieces"][1]["outcome"] == "recovered"),
        format!("a piece whose record says its coins came back: {:?}", o4.as_ref().map(|o| (o["recovered_n"].clone(), o["settled"].clone(), o["pieces"][1]["outcome"].clone()))));
    // O6 (Codex review of 3b2811635): every piece final but no receipt read yet: not done, kept four days on; once read, dropped
    let _ = case("o6", &ov[0], &os, &all);
    NOW.with(|t| *t.borrow_mut() += 4 * 86_400_000);
    let unread = reopened("ETH");
    let kept_unread = !saved().is_empty();
    // the receipt comes: that reopening reads it and drops the order (done, and past three days)
    RECEIPT.with(|r| *r.borrow_mut() = Some((21_000, 12_000_000_000)));
    let gone = reopened("ETH").is_none() && saved().is_empty();
    // and the same order reopened within its three days with the receipt read reads done
    NOW.with(|t| *t.borrow_mut() = 1_000_000);
    let read_now = case("o6-read", &ov[0], &os, &all);
    RECEIPT.with(|r| *r.borrow_mut() = None);
    t.check("O6", unread.as_ref().is_some_and(|o| o["settled"] == true && o["done"] == false && o["fee_open_n"] == n) && kept_unread
            && read_now.as_ref().is_some_and(|o| o["done"] == true && o["fee_open_n"] == 0) && gone,
        format!("every piece final, four days on: receipt unread {:?}, kept {kept_unread}; read {:?}; then dropped {gone}",
            unread.as_ref().map(|o| (o["settled"].clone(), o["done"].clone(), o["fee_open_n"].clone())), read_now.as_ref().map(|o| (o["done"].clone(), o["fee_open_n"].clone()))));
    }
    // D6
    reset(NORMAL, 15_000);
    let held: u64 = 1_234_567_890_123;
    let x = buy_held("XMR", held, false, wire_pay("XMR"));
    let (w, s) = (wire(), store());
    let ok6a = x.is_ok() && w.len() == 1 && s.len() == 1 && s[0].deposit_atomic == Some(w[0].2) && w[0].2 < held
        && covered("XMR", w[0].2, (s[0].usdm_out * 1e8).round() as u64);
    let xmr_sent = w.first().map_or(0, |x| x.2);
    reset(NORMAL, 15_000);
    let b = buy_held("BTC", 1_000_000, true, wire_pay("BTC"));
    t.check("D6", ok6a && b.as_ref().is_err_and(|e| e.contains("whole pieces")) && calls("record") == 0 && wire().is_empty(),
        format!("Monero {held}: sent {xmr_sent} (the deposit it needs; the rest stays held) {ok6a}; Bitcoin stated whole: {:?}, {} recorded, {} sent",
            b.as_ref().err(), calls("record"), wire().len()));
    // D7
    reset(NORMAL, 15_000);
    let nq = holdings::quote("NOR", 1.2345678, "USDm");
    let nq_pools = calls("pools");
    let ns = holdings::swap("NOR", 1.2345678, "USDm");
    let nor_hops = calls("hop");
    let nor = nq.as_ref().is_ok_and(|q| q["via_coin"] == "Monero") && nq_pools > 0 && ns.is_ok() && nor_hops == 1 && store().is_empty();
    let mut sat_ok = true;
    for (c, amt, _, _) in cases {
        reset(NORMAL, 15_000);
        let n = holdings::quote(c, amt, "SAT").ok().and_then(|q| q["pieces_n"].as_u64()).unwrap_or(0);
        let r = holdings::swap(c, amt, "SAT");
        sat_ok &= n > 0 && r.is_ok() && u64::from(calls("pools")) == n && calls("hop") == 0 && store().is_empty() && wire().len() as u64 == n;
    }
    t.check("D7", nor && sat_ok, format!("a coin with no reserve: quote via {:?}, pools asked {nq_pools}, hop opened {}; every coin's SAT swap goes through the pools, piece by piece: {sat_ok}",
        nq.as_ref().ok().map(|q| q["via_coin"].clone()), nor_hops));
    // D8
    let words: Vec<(String, String)> = ["ETH", "SOL", "ZEC"].iter().map(|c| (holdings::approval_route(c, "USDm"), holdings::approval_route(c, "SAT"))).collect();
    t.check("D8", words.iter().all(|(u, s)| u == "through its own reserve" && s == "through the SAT pools"), format!("the approval's route for ETH, SOL, ZEC (USDm, SAT): {words:?}"));
    println!("RUST {} failed", t.fails);
    std::process::exit(if t.fails == 0 { 0 } else { 1 });
}
'''

NODE_CHECKS = r'''
const data = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
let fails = 0;
const check = (name, ok, what) => { console.log((ok ? 'PASS ' : 'FAIL ') + name + ': ' + what); if (!ok) fails++; };
for (const c of data.coins) {
  const d = data[c.t] || {};
  const q = d.quote, r = d.receipt, qs = d.sat;
  if (!q || !r || !qs) { check('U1-' + c.t, false, 'no quote or receipt to show'); continue; }
  const n = (v) => Number(v || 0).toLocaleString(undefined, { maximumFractionDigits: c.dg });
  let accepted = true;
  try { checkedSwapQuote(q, 'USDm', c.k, c.amt, c.dg); } catch (_) { accepted = false; }
  const receipt = publishedPieces(r, q) && r['kept_' + c.k] === q['kept_' + c.k];
  check('U1-' + c.t, accepted && receipt, 'the screen accepts the quote ' + accepted + ' and the receipt ' + receipt);
  const text = typeof pieceSwapText === 'function' ? pieceSwapText(q, c.t, c.k, 'USDm', n) : '(the screen has no route-aware preview)';
  const sat = typeof pieceSwapText === 'function' ? pieceSwapText(qs, c.t, c.k, 'SAT', n) : '';
  check('U2-' + c.t, text.includes('each deposited to ' + c.name + "'s own reserve") && !text.includes('SAT pools') && !text.includes('Monero') && sat.includes('through the SAT pools'),
    JSON.stringify(text) + ' / SAT: ' + JSON.stringify(sat));
  const lines = []; if (typeof pushCashInFee === 'function') pushCashInFee(lines, q);
  const pool = []; pushAppFee(pool, q);
  check('U3-' + c.t, lines.length === 1 && lines[0].usd === q.cash_in_fee_usd && /0\.10 %/.test(lines[0].label) && lines[0].cost === true && pool.length === 0,
    'cash-in line ' + JSON.stringify(lines[0] || null) + ', pools\' fee lines ' + pool.length);
}
// U4-U6: a swap stopped partway, and reopening it (the page's own functions; the core's reply and the DOM SIMULATED)
let reply = null, asked = [];
async function walletCore(cmd, args) { asked.push([cmd, args]); return reply; }
const nodes = {};
const document = { getElementById: (id) => nodes[id] || (nodes[id] = { id, kids: [], textContent: '', replaceChildren(...k) { this.kids = k; } }),
  createElement: () => ({ textContent: '' }) };
(async () => {
  const cases = [['ETH', 'eth', 9, 1.2345678, ['Stopped after 2 of ', 'Sent: ', ' ETH in 2 pieces, originally quoted for ', 'Not sent: ', ' stays in your ETH'], ['Uncertain']],
                 ['SOL', 'sol', 9, 2.345, ['Stopped after 2 of ', 'Sent: ', 'Uncertain: ', ' SOL in 1 piece may have left your key', 'Not sent: '], []]];
  for (const [t, k, dg, amt, want, never] of cases) {
    const r = (data[t] || {}).partial, q = (data[t] || {}).pquote;
    const n = (v) => Number(v || 0).toLocaleString(undefined, { maximumFractionDigits: dg });
    if (!r || !q || typeof directSwapText !== 'function') { check('U4-' + t, false, 'no stopped swap\'s report to show (' + (r ? 'the screen has no report text' : 'the core gave none') + ')'); continue; }
    reply = r;
    let caught = null;
    try { await submitHoldingSwap('wallet_' + k + '_swap', k, amt, q); } catch (e) { caught = e; }
    const text = caught && caught.report ? directSwapText(caught.report, t, k, n) : String(caught && caught.message);
    const amounts = text.includes('Sent: ' + n(r['submitted_' + k]) + ' ' + t) && text.includes('Not sent: ' + n(r['not_sent_' + k]) + ' ' + t)
      && (r.uncertain_n === 0 || text.includes('Uncertain: ' + n(r['uncertain_' + k]) + ' ' + t));
    check('U4-' + t, !!(caught && caught.report === r) && amounts && want.every((w) => text.includes(w)) && never.every((w) => !text.includes(w)), JSON.stringify(text));
    // U5: a report naming a piece the quote does not
    const bent = JSON.parse(JSON.stringify(r)); bent.pieces[0].piece = bent.pieces[0].piece / 10;
    reply = bent;
    let refused = null;
    try { await submitHoldingSwap('wallet_' + k + '_swap', k, amt, q); } catch (e) { refused = e; }
    // and a report whose flags disagree with its pieces (claiming every piece delivered)
    const flags = JSON.parse(JSON.stringify(r)); flags.delivered = true; flags.settled = true;
    reply = flags;
    let refusedFlags = null;
    try { await submitHoldingSwap('wallet_' + k + '_swap', k, amt, q); } catch (e) { refusedFlags = e; }
    // and one claiming done (droppable) with nothing else changed
    const done = JSON.parse(JSON.stringify(r)); done.done = !r.done;
    reply = done;
    let refusedDone = null;
    try { await submitHoldingSwap('wallet_' + k + '_swap', k, amt, q); } catch (e) { refusedDone = e; }
    check('U5-' + t, !!refused && !refused.report && /uncertain/i.test(refused.message) && !!refusedFlags && !refusedFlags.report && !!refusedDone && !refusedDone.report,
      'a report whose first piece is not the quote\'s: ' + JSON.stringify(refused && { report: !!refused.report, message: refused.message })
      + '; one claiming every piece delivered: ' + JSON.stringify(refusedFlags && { report: !!refusedFlags.report })
      + '; one whose done disagrees: ' + JSON.stringify(refusedDone && { report: !!refusedDone.report }));
  }
  // U7: the submission carries the quote's piece fee; a pieced quote without one is refused
  {
    const q7 = (data.ETH || {}).quote;
    asked = []; reply = (data.ETH || {}).receipt;
    let err = null;
    try { await submitHoldingSwap('wallet_eth_swap', 'eth', 1.2345678, q7); } catch (e) { err = e; }
    const carried = !!q7 && typeof q7.piece_fee_atomic === 'string' && asked.length === 1 && asked[0][1].piece_fee_atomic === q7.piece_fee_atomic;
    const bare = JSON.parse(JSON.stringify(q7 || {})); delete bare.piece_fee_atomic;
    let refusedBare = false;
    try { checkedSwapQuote(bare, 'USDm', 'eth', 1.2345678, 9); } catch (_) { refusedBare = true; }
    check('U7', !err && carried && refusedBare, 'sent with the swap ' + JSON.stringify(asked[0] && asked[0][1]) + ' (quote ' + JSON.stringify(q7 && q7.piece_fee_atomic)
      + '); a quote without it refused ' + refusedBare + (err ? '; ' + err.message : ''));
  }
  // U8: the confirmation calls Ether's fee a maximum, SOL's not
  {
    const n9 = (v) => Number(v || 0).toLocaleString(undefined, { maximumFractionDigits: 9 });
    const le = typeof pieceFeeLine === 'function' && data.ETH ? pieceFeeLine(data.ETH.quote, 'ETH', 'eth', 'Ethereum', n9) : null;
    const ls = typeof pieceFeeLine === 'function' && data.SOL ? pieceFeeLine(data.SOL.quote, 'SOL', 'sol', 'Solana', n9) : null;
    check('U8', !!le && le.detail.startsWith('at most ') && le.usd === data.ETH.quote.fee_usd && le.cost === true && !!ls && !ls.detail.includes('at most'),
      JSON.stringify(le) + ' / ' + JSON.stringify(ls));
  }
  // U9: reopening shows where each swap stands, and the fees paid or at most
  {
    const n = (v) => Number(v || 0).toLocaleString(undefined, { maximumFractionDigits: 9 });
    const c = { id: 'eth', coin: 'ETH', key: 'eth' };
    const cases = [['o5', ['Every piece delivered: '], ['unresolved', 'never left']], ['o1', [' pieces delivered (', 'never left your key'], ['Every piece']],
      ['o2', [' unresolved.', 'Unresolved: ', 'deposit record closed'], ['Every piece']], ['o3', ['Unresolved: ', 'it was sent'], ['Every piece']],
      ['o4', ['1 returned to you'], ['Every piece', 'Unresolved', ', minting ']], ['reopen_unmined', ['Network fees: 0 ETH paid, at most ', 'awaiting final fee confirmation'], ['not yet mined']],
      ['reopen_paid', ['Network fees: ', ' ETH paid.'], ['awaiting final fee confirmation', 'not yet mined', 'at most']]];
    const shown = [];
    let ok = typeof showDirectSwaps === 'function';
    for (const [kind, want, never] of cases) {
      const s = (data.ETH || {})[kind];
      if (!s || !ok) { ok = false; shown.push(kind + ': none'); continue; }
      reply = { coin: 'ETH', swaps: [s] };
      await showDirectSwaps(c, n);
      const line = (nodes.ethSwapOpen.kids[0] || {}).textContent || '';
      const good = want.every((w) => line.includes(w)) && never.every((w) => !line.includes(w));
      ok = ok && good;
      shown.push(kind + (good ? ' ok' : ' WRONG') + ': ' + line);
    }
    check('U9', ok, JSON.stringify(shown));
  }
  // U6: reopening
  const open = (data.ETH || {}).reopen, wrong = (data.ETH || {}).reopen_wrong;
  if (!open || !wrong || typeof showDirectSwaps !== 'function') { check('U6', false, 'nothing reopened to show (' + (open ? 'the screen cannot show it' : 'the core gave none') + ')'); }
  else {
    const n = (v) => Number(v || 0).toLocaleString(undefined, { maximumFractionDigits: 9 });
    const c = { id: 'eth', coin: 'ETH', key: 'eth' };
    asked = []; reply = { coin: 'ETH', swaps: [open] };
    await showDirectSwaps(c, n);
    const line = (nodes.ethSwapOpen.kids[0] || {}).textContent || '';
    reply = { coin: 'ETH', swaps: [wrong] };
    await showDirectSwaps(c, n);
    const bad = (nodes.ethSwapOpen.kids[0] || {}).textContent || '';
    const askedRight = asked.length === 2 && asked.every(([cmd, a]) => cmd === 'wallet_usdm_direct_swaps' && a.coin === 'ETH');
    check('U6', data.form_reopens && askedRight && line.startsWith('Swap to USDm on ') && line.includes('1 of 2 credited for good') && !line.includes('Does not match')
      && bad.includes('Does not match its order:') && bad.includes('another deposit'),
      'form asks on opening ' + data.form_reopens + ', asked ' + JSON.stringify(asked) + '; shown ' + JSON.stringify(line) + ' / differing ' + JSON.stringify(bad));
  }
  console.log('NODE ' + fails + ' failed');
  process.exit(fails ? 1 : 0);
})();
'''


def build(t):
    """The program, from the revision's texts `t`."""
    lib, hold, assets, peg = t['lib'], t['hold'], t['assets'], t['peg']
    rows = []
    harness = {'BTC': ('Bitcoin', 8, 'Some(1)', 101, 'NativeRest', [100_000, 1_000_000, 10_000_000, 100_000_000, 1_000_000_000, 10_000_000_000]),
               'XMR': ('Monero', 12, 'Some(2)', 102, 'Monero', [10_000_000_000, 100_000_000_000, 1_000_000_000_000, 10_000_000_000_000, 100_000_000_000_000, 1_000_000_000_000_000])}
    s0 = []
    for ticker, _amt, _k, name in COINS:
        dec, psm, kind, denoms = real_row(assets, ticker)
        s0.append((ticker, dec, psm.startswith('Some('), kind, len(denoms) == 6))
        harness[ticker] = (name, dec, f'Some({len(harness) + 1})', 101 + len(harness), kind, denoms)
    eth = harness['ETH']
    harness['NOR'] = ('NoReserve', eth[1], 'None', 199, 'Ethereum', eth[5])
    for ticker, (name, dec, psm, ledger, kind, denoms) in harness.items():
        rows.append(f'            BridgeCoin {{ ticker: "{ticker}", name: "{name}", decimals: {dec}, psm_ledger: {psm}, coin_ledger: {ledger}, '
                    f'address_kind: AddressKind::{kind}, coin_denoms: {denoms} }},')
    want = {'ETH': 'Ethereum', 'SOL': 'Solana', 'ZEC': 'Zcash'}
    ok0 = all(p and k == want[tk] and six for tk, _d, p, k, six in s0)
    # S1: the record's stated deposit (lib.rs) and the custodians' arrival and cover checks (node.rs)
    s1a = 'None => deposit_atomic_for(&asset, usdm_amount, backing_bps),' in lib
    s1b = 'if confirmed < delta.deposit_value {' in t['node'] and 'mint_is_covered_by_priced_deposit(ledger, delta.deposit_value, delta.mint)' in t['node']
    s = (f'    t.check("S0", {str(ok0).lower()}, "the real rows (ticker, decimals, names a USDm ledger, kind, six pieces): {s0}".to_string());\n'
         f'    t.check("S1", {str(s1a and s1b).lower()}, "the record states deposit_atomic_for {s1a}; custodians refuse less arriving and cover the stated deposit {s1b}".to_string());\n')
    lib_fns = ''.join(fw.top_fn(lib, f) for f in ['held_usdm_plan', 'held_coin_buy_usdm', 'deposit_sweep_fee', 'deposit_atomic_for', 'deposit_units_at',
                                                 'usdm_atomic_for_units', 'interface_fee', 'usdm_to_atomic', 'swap_fee_sat'])
    lib_consts = ''.join(const(lib, c) for c in ['SWEEP_FEE_SATS', 'FEE_BPS_CASH', 'FEE_BPS_SWAP'])
    whole = 'whole: bool' in fw.top_fn(lib, 'held_coin_buy_usdm')
    buy = ('fn buy_held(asset: &str, units: u64, whole: bool, pay: impl FnOnce(&str, u64) -> Result<String, String>) -> Result<serde_json::Value, String> {\n'
           + ('    held_coin_buy_usdm(asset, units, whole, pay)\n' if whole else '    held_coin_buy_usdm(asset, units, pay) // this revision has no whole piece\n') + '}\n')
    hold_fns = ''.join(fw.top_fn(hold, f) for f in ['rungs_swap', 'rung_pieces', 'rungs_quote', 'rungs_quote_json', 'usdm_via_hop_quote', 'usdm_hop_coin',
                                                   'swap_fee_usd', 'net_of_swap_fee', 'held_row'])
    hold_fns += ''.join(fw.optional(fw.top_fn, hold, f) for f in ['usdm_direct', 'pieced_route', 'usdm_piece_plan', 'usdm_direct_quote', 'usdm_direct_swap'])
    hold_fns += const(hold, 'POOLED_TARGETS') + const(hold, 'SAT_DEFAULT_BUCKET') + const(hold, 'ZEC_PIECE_FEE_ZAT') + const(hold, 'HOP_OPEN_MS')
    # the piece fee and, since the review of a80ee4cdc, the saved order, its report, reopening and the fee-bounded send; since the
    # review of 786501c2b, each piece's outcome and Ether's paid fee
    hold_fns += fw.optional(fw.top_fn, hold, 'piece_fee')
    saved_order = ['native_units', 'piece_fee_atomic', 'piece_fee_is_max', 'native_decimals', 'native_atomic', 'usdm_direct_path', 'read_usdm_direct', 'write_usdm_direct',
                   'save_usdm_direct', 'drop_usdm_direct', 'close_unpaid_record', 'direct_record', 'direct_piece_mismatch', 'direct_piece_outcome',
                   'usdm_direct_report', 'usdm_direct_swaps_blocking', 'fill_paid_fees', 'paid_fee_atomic', 'direct_piece_send']
    hold_fns += ''.join(fw.optional(fw.top_fn, hold, f) for f in saved_order)
    # the swap as the page submits it: the quote the person approves, then the swap carrying its piece fee (a revision before the
    # review of 786501c2b carries none: its swap reads its own)
    if 'piece_fee_atomic: &str' in fw.top_fn(hold, 'rungs_swap'):
        swap = ('    pub fn swap(t: &str, amount: f64, to: &str) -> Result<serde_json::Value, String> {\n'
                '        let q = rungs_quote(held_row(t)?, amount, to)?;\n'
                '        let fee = q["piece_fee_atomic"].as_str().ok_or("the quote names no piece fee")?.to_string();\n'
                '        rungs_swap(held_row(t)?, amount, to, &fee)\n    }\n'
                '    pub fn swap_at(t: &str, amount: f64, to: &str, fee: &str) -> Result<serde_json::Value, String> { rungs_swap(held_row(t)?, amount, to, fee) }\n')
    else:
        swap = ('    pub fn swap(t: &str, amount: f64, to: &str) -> Result<serde_json::Value, String> { rungs_swap(held_row(t)?, amount, to) }\n'
                '    pub fn swap_at(t: &str, amount: f64, to: &str, _fee: &str) -> Result<serde_json::Value, String> { rungs_swap(held_row(t)?, amount, to) }\n')
    # Earn's deposit from a held coin, where it carries the approved fee (an older one reads the coin's fee by ticker: not compiled)
    if 'piece_fee_atomic: String' in fw.optional(fw.top_fn, hold, 'coin_earn_blocking'):
        hold_fns += ''.join(fw.top_fn(hold, f) for f in ['coin_earn_pieces', 'coin_earn_quote_blocking', 'coin_earn_blocking']) + const(hold, 'ZAT')
        swap += ('    pub fn earn_quote(c: &str, amount: f64) -> Result<serde_json::Value, String> { coin_earn_quote_blocking(c.into(), amount) }\n'
                 '    pub fn earn(c: &str, amount: f64, fee: &str) -> Result<serde_json::Value, String> { coin_earn_blocking(c.into(), amount, fee.into()) }\n')
    else:
        swap += ('    pub fn earn_quote(_c: &str, _a: f64) -> Result<serde_json::Value, String> { Err("this revision\'s Earn deposit carries no approved fee".into()) }\n'
                 '    pub fn earn(_c: &str, _a: f64, _f: &str) -> Result<serde_json::Value, String> { Err("this revision\'s Earn deposit carries no approved fee".into()) }\n')
    hold_fns += ''.join(fw.optional(rs_struct, hold, s) for s in ['DirectPiece', 'UsdmDirect', 'DirectRecord'])
    if 'fn usdm_direct_swaps_blocking(' in hold:
        hold_fns += '    pub fn reopen(t: &str) -> Result<serde_json::Value, String> { usdm_direct_swaps_blocking(t.to_string()) }\n'
    else:
        hold_fns += '    pub fn reopen(_t: &str) -> Result<serde_json::Value, String> { Err("this revision cannot reopen a swap to USDm".into()) }\n'
    # S2: the reopen command registered in the app's one handler list and granted to the wallet window
    handler = fw.optional(fw.grab, lib, r'tauri::generate_handler!\[.*?\]', 'handler')
    s2 = ('off_ui_thread!(wallet_usdm_direct_swaps => usdm_direct_swaps_blocking(coin: String));' in lib
          and re.search(r'^\s*wallet_usdm_direct_swaps,\s*$', handler, re.M) is not None and '"allow-wallet-usdm-direct-swaps"' in t['cap'])
    s += f'    t.check("S2", {str(s2).lower()}, "the reopen command registered, listed in the handler and granted to the wallet window: {s2}".to_string());\n'
    # S3: the approvals name the piece fee, and Earn's page checks and sends it (text)
    approvals = {c: fw.optional(fw.grab, lib, r'^off_ui_thread_approved!\(' + c + r' =>[^\n]*\n', c) for c in ['wallet_eth_swap', 'wallet_sol_swap', 'wallet_zec_swap', 'wallet_coin_earn']}
    s3_words = all('piece_fee_atomic: String' in l and '{piece_fee_atomic}' in l for l in approvals.values())
    s3_units = ('at most {piece_fee_atomic} wei' in approvals['wallet_eth_swap'] and 'at most {piece_fee_atomic} lamports' in approvals['wallet_sol_swap']
                and 'fee of {piece_fee_atomic} zatoshis' in approvals['wallet_zec_swap'])
    s3_earn = ("walletCore('wallet_coin_earn', { coin, amount: Number(amt), piece_fee_atomic: quote.piece_fee_atomic });" in t['app']
               and '|| !approvedPieceFee(native)) {' in t['app'])
    s3 = s3_words and s3_units and s3_earn
    s += (f'    t.check("S3", {str(s3).lower()}, "the approvals name the piece fee {s3_words}, Ether and SOL at most and Zcash exactly {s3_units}; '
          f'Earn\'s page checks and sends it {s3_earn}".to_string());\n')
    # S4 (Codex review of 3b2811635): every call of a changed function, the in-tree tests included (which no extraction compiles),
    # passes as many arguments as its signature takes
    s4_bad = []
    for name in ['rungs_swap', 'eth_swap_blocking', 'sol_swap_blocking', 'zec_swap_blocking', 'coin_earn_blocking', 'coin_earn_quote_blocking',
                 'direct_piece_send', 'usdm_direct_swap']:
        sig = re.search(r'\bfn ' + name + r'\b', hold)
        if not sig:
            continue
        want = arity(hold, hold.index('(', sig.end()), angles=True)
        for label, text in (('holdings.rs', hold), ('lib.rs', lib)):
            for m in re.finditer(r'(?<![\w:])(?:super::|crate::holdings::|holdings::)?' + name + r'\(', text):
                if text[max(0, m.start() - 3):m.start()] == 'fn ':
                    continue
                got = arity(text, m.end() - 1)
                if got != want:
                    s4_bad.append(f'{label}:{text.count(chr(10), 0, m.start()) + 1} {name} {got}/{want}')
    s += f'    t.check("S4", {str(not s4_bad).lower()}, "every call of a changed function passes its signature\'s arguments (tests included): {s4_bad}".to_string());\n'
    # the approval's words, as each coin's command writes them (lib.rs)
    arms = []
    for ticker, cmd in [('ETH', 'wallet_eth_swap'), ('SOL', 'wallet_sol_swap'), ('ZEC', 'wallet_zec_swap')]:
        line = fw.grab(lib, r'^off_ui_thread_approved!\(' + cmd + r' =>[^\n]*\n', cmd)
        if f'holdings::pieced_route("{ticker}", &to)' in line:
            arms.append(f'        "{ticker}" => pieced_route("{ticker}", to).to_string(),')
        else:
            m = re.search(r'\{to\} ([^,"]*), in standard pieces', line)
            arms.append(f'        "{ticker}" => {json.dumps(m.group(1) if m else "(no route named)")}.to_string(),')
    approval = '    pub fn approval_route(t: &str, to: &str) -> String {\n        match t {\n' + '\n'.join(arms) + '\n        _ => String::new(),\n        }\n    }\n'
    parts = {
        '//PRICE_SCALE': const(t['liq'], 'PRICE_SCALE'),
        '//SWEEP_MIN': const(t['btc'], 'DEPOSIT_SWEEP_FEE_MIN_SATS'),
        '//ROWS': '\n'.join(rows),
        '//SPLIT': fw.top_fn(t['pool'], 'split_to_coin_denoms'),
        '//PEG_METHODS': ''.join(fw.method(peg, m) for m in ['priced_value', 'required_ratio_bps', 'mint_is_covered_by_priced_deposit']),
        '//LIB': lib_consts + lib_fns,
        '//HOLD': hold_fns,
        '//SWAP': swap,
        '//COIN_IDS': ''.join(f'        pub const COIN_{tk}_ASSET_ID: u32 = {harness[tk][3]};\n' for tk in ['ETH', 'SOL', 'ZEC']),
        '//APPROVAL': approval,
        '//BUY': buy,
        '//S': s,
    }
    prog = PRELUDE
    for mark, body in parts.items():
        prog = prog.replace(mark, body)
    return prog


def screen(app):
    """The screen's own functions the checks call; a revision without one leaves it out (its check then fails)."""
    out = [fw.grab(app, r'^const APP_FEE_DETAIL = [^\n]*\n', 'APP_FEE_DETAIL')]
    for f in ['appFeeLine', 'pushAppFee', 'receiptId', 'publishedPieces', 'matchesPieceQuote', 'checkedSwapQuote']:
        out.append(js_fn(app, f))
    for f in ['approvedPieceFee', 'pieceFeeLine', 'pushCashInFee', 'pieceSwapText', 'directReportMatches', 'directSwapText', 'showDirectSwaps', 'submitHoldingSwap']:
        out.append(fw.optional(js_fn, app, f))
    return ''.join(out)


def form_reopens(app):
    """The swap form asks for the coin's saved swaps when it opens, into a block of its own (read from its source)."""
    form = fw.optional(js_fn, app, 'coinSwapForm')
    return "id=\"' + c.id + 'SwapOpen\"" in form and '  showDirectSwaps(c, n);\n' in form


def run(rev='WORK', sabotage=''):
    start = time.monotonic()
    t = {k: fw.src(rev, p) for k, p in FILES.items()}
    for key, find, repl in SABOTAGE.get(sabotage, []):
        if t[key].count(find) != 1:
            raise ValueError(f'sabotage {sabotage!r}: its text is not in {key} exactly once')
        t[key] = t[key].replace(find, repl)
    externs = []
    for name, (file, digest) in ARCHIVES.items():
        p = PIN / file
        if hashlib.sha256(p.read_bytes()).hexdigest()[:16] != digest:
            print(f'the {name} archive is not the pinned one')
            return 2
        externs += ['--extern', f'{name}={p}']
    prog = build(t)
    node = shutil.which('node')
    fails = 0
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'c.rs').write_text(prog)
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', '-L', 'dependency=' + str(PIN), *externs, 'c.rs', '-o', 'c'], cwd=tmp, capture_output=True, text=True, timeout=180)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
            return 2
        r = subprocess.run(['./c'], cwd=tmp, capture_output=True, text=True, timeout=60)
        data = {'coins': [{'t': tk, 'amt': a, 'k': k, 'dg': real_row(t['assets'], tk)[0], 'name': nm} for tk, a, k, nm in COINS],
                'form_reopens': form_reopens(t['app'])}
        for line in r.stdout.splitlines():
            if line.startswith('JSON '):
                _, coin, kind, body = line.split(' ', 3)
                data.setdefault(coin, {})[kind] = json.loads(body)
            else:
                print(line)
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
            return 2
        fails += r.returncode
        if not node:
            print('FAIL U: no node to run the screen\'s functions')
            return 1
        Path(tmp, 'data.json').write_text(json.dumps(data))
        Path(tmp, 'u.js').write_text(screen(t['app']) + NODE_CHECKS)
        u = subprocess.run([node, 'u.js', 'data.json'], cwd=tmp, capture_output=True, text=True, timeout=30)
        print(u.stdout, end='')
        if u.returncode not in (0, 1):
            print(f'node ended {u.returncode}: {u.stderr[-1500:]}')
            return 2
        fails += u.returncode
    code = 1 if fails else 0
    print(f'Isolated only {rev}{" sabotage " + sabotage if sabotage else ""} exit {code} {int((time.monotonic() - start) * 1000)} ms '
          '(coin rows, price mark, ratio, the Buy card\'s record, the swap file, chain transfers, the pools and the hop SIMULATED)')
    return code


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
