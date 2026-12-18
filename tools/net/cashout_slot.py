"""A cash-out's sealed slot is refused at every door for a destination no coin row pays (lane claude-bridge, 2026-12-15).

Answers Codex REVIEW of 0e4cb43a3 ("Unrecognized ticket inputs fall through toward the default ledger ... Establish rejection at
every boundary before acceptance"). At 01a060a29 `/peg_out_ticket` read any destination through `bridge_assets::by_address`, whose
answer for a string no kind claims is the native row: a destination this node cannot pay was sealed to every custodian as
`ticket:btc` (a coin burn as `ticket:coin:btc`), and the burn executor read its slot with no kind check. Now ONE door,
`cashout_ticket::slot_for_destination`, gates the destination by `bridge::redeem_dest` (what `/peg_out` refuses) and takes the
row from the table; the executor refuses a slot no row names before it reads `coin_ledger_of(..).unwrap_or(0)`.

Extracted byte for byte from the revision: `redeem_dest`, `RedeemDest`, the network readers (`btc_net`, `xmr_net_byte`,
`zec_net`), the Bitcoin decoders (`script_pubkey_for_address`, `decode_segwit`, `decode_base58check`, `sha256d`), the bech32 and
CryptoNote base58 codecs, `is_monero_address`, `xmr_address_net`, Ethereum's `parse_address` with its EIP-55 spelling, the coin
table (`COINS`, `AddressKind::claims`, `by_address`), every ticket kind, `request_slot`, `usdm_ledger_of`, `coin_ledger_of`,
`parse_request_slot`, `slot_for_destination` and `PegLedger::peg_out_asset_for`. Zcash, Solana, SHA-256 and Keccak are the
pinned archives' own. SIMULATED: the taproot output key (`p2tr_script_pubkey`: the curve tweak is not run; no claim reads the
script) and the process environment (`penv::var` reads the real environment, set to a testnet node). The door's caller and the
executor's gate are read as text (W1 to W3). At a revision before the door, its stand-in is the ticket handler's own lines,
checked present there.

usage: python3 -I -B tools/net/cashout_slot.py [WORK | <rev>] [sabotage]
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
ARCHIVES = {
    'zcash_address': ('libzcash_address-0776f66aa1ca3423.rlib', 'e3f97b498e35cfc8'),
    'zcash_protocol': ('libzcash_protocol-49d22c5e0f39c785.rlib', '4f8f82d654d163b9'),
    'bs58': ('libbs58-5c090cc2c5209d70.rlib', '85d29733fa3c44ee'),
    'sha2': ('libsha2-19623c0a19b4ba7e.rlib', 'ce63b8301fb6e7bd'),
    'sha3': ('libsha3-14cfa783b85c2017.rlib', 'd90e5b0f8d6b20a8'),
}
# the ticket handler's own lines at a revision before the door (01a060a29 and earlier): the stand-in below is exactly these
OLD_HANDLER = '''            let row = crate::bridge_assets::by_address(&redeem_to);
            // ⭐ §18.14: a coin note's burn names its coin kind in the sealed slot; it pays from its own ledger
            let coin_burn = json_num_field(body, "coin").is_some_and(|c| c == 1);
            if !coin_burn && row.psm_ledger.is_none() {
                return (200, err_json("NO_USDM_LEDGER")); // B3-ROW: a USDm cash-out to a coin held only as a coin (Ether) is refused
            }'''
OLD_DOOR = '''pub fn slot_for_destination(redeem_to: &str, coin_burn: bool) -> Result<String, &'static str> {
    // STAND-IN at a revision before the door: rpc_http.rs's `/peg_out_ticket` lines, checked present there
    let row = crate::bridge_assets::by_address(redeem_to);
    if !coin_burn && row.psm_ledger.is_none() {
        return Err("NO_USDM_LEDGER");
    }
    Ok(if coin_burn { row.coin_kind.to_string() } else { crate::cashout_ticket::request_slot(row) })
}
'''


def typed(text, head):
    """A derived enum or struct, its derive line included."""
    return fw.grab(text, r'^#\[derive\([^\n]*\)\]\n' + re.escape(head) + r' \{.*?^}\n', head)


def const(text, name, vis='pub '):
    return fw.grab(text, r'^' + re.escape(vis) + r'const ' + re.escape(name) + r':[^\n]*;\n', name)


def handler(rpc, route):
    start = rpc.index(f'("POST", "{route}") => {{')
    return rpc[start:rpc.index('        ("', start + 10)]


def build(rev, sabotage='', coinonly=False):
    t = {k: fw.src(rev, NODE + f + '.rs') for k, f in
         {'assets': 'bridge_assets', 'bridge': 'bridge', 'btc': 'btc_tx', 'eth': 'eth_vault', 'ticket': 'cashout_ticket',
          'peg': 'peg', 'pool': 'peg_pool', 'rpc': 'rpc_http', 'node': 'node', 'pins': 'node/pins'}.items()}
    for path, find, repl in SABOTAGE.get(sabotage, []):
        if t[path].count(find) != 1:
            raise ValueError(f'sabotage {sabotage!r}: its text is not in {path} exactly once')
        t[path] = t[path].replace(find, repl)
    a, b, x, e, k, p = t['assets'], t['bridge'], t['btc'], t['eth'], t['ticket'], t['peg']
    door = fw.optional(fw.top_fn, k, 'slot_for_destination')
    if not door:
        if OLD_HANDLER not in t['rpc']:
            raise ValueError('no door, and the ticket handler is not the lines its stand-in copies')
        door = OLD_DOOR
    begin = a.index('pub const COINS:')
    table = a[begin:a.index('\n];', begin) + 3] + '\n'
    if coinonly:
        # a coin held only as a coin: Ether's row with no USDm ledger (its coin ledger unchanged)
        if table.count('psm_ledger: Some(crate::peg::ETH_PEG_ASSET_ID)') != 1:
            raise ValueError('Ether\'s row no longer names its USDm ledger once')
        table = table.replace('psm_ledger: Some(crate::peg::ETH_PEG_ASSET_ID)', 'psm_ledger: None')
    kinds = ''.join(l + '\n' for l in k.splitlines() if l.startswith('pub const KIND_'))
    claims = fw.method(a, 'claims')
    peg_ids = ['NATIVE_PEG_ASSET_ID', 'XMR_PEG_ASSET_ID', 'ETH_PEG_ASSET_ID', 'SOL_PEG_ASSET_ID', 'ZEC_PEG_ASSET_ID', 'COIN_BTC_ASSET_ID',
               'COIN_XMR_ASSET_ID', 'COIN_ETH_ASSET_ID', 'COIN_SOL_ASSET_ID', 'COIN_ZEC_ASSET_ID', 'ETH_PRICE_ASSET_ID', 'SOL_PRICE_ASSET_ID',
               'ZEC_PRICE_ASSET_ID']
    prog = ('#![allow(dead_code, unused_imports, unused_variables)]\n'
            'pub mod penv { // SIMULATED: the process environment (a testnet node)\n'
            '    pub fn var(k: &str) -> Result<String, std::env::VarError> { std::env::var(k) } }\n'
            'pub mod btc_tx { use sha2::{Digest, Sha256};\n'
            + typed(x, 'pub enum BtcNet') + fw.grab(x, r'^impl BtcNet \{.*?^}\n', 'impl BtcNet') + fw.top_fn(x, 'sha256d')
            + fw.top_fn(x, 'script_pubkey_for_address') + fw.top_fn(x, 'decode_segwit') + const(x, 'B58', '')
            + fw.top_fn(x, 'decode_base58check')
            + '// SIMULATED: the taproot output key (the curve tweak is not run; no claim reads the script)\n'
              'pub fn p2tr_script_pubkey(x: &[u8; 32]) -> Vec<u8> { let mut s = vec![0x51, 0x20]; s.extend_from_slice(x); s }\n}\n'
            'pub mod bridge { use sha3::Digest;\n'
            + ''.join(const(b, n) for n in ['CHARSET', 'BECH32_CONST', 'BECH32M_CONST'])
            + ''.join(fw.top_fn(b, n) for n in ['bech32_polymod', 'hrp_expand', 'convertbits'])
            + const(b, 'CN_B58_ALPHABET', '') + const(b, 'CN_B58_ENCODED_SIZES', '')
            + ''.join(fw.top_fn(b, n) for n in ['cn_decoded_size', 'cn_encode_block', 'cn_base58_encode', 'cn_base58_decode',
                                                'is_monero_address', 'xmr_address_net', 'xmr_net_byte', 'btc_net', 'zec_net'])
            + typed(b, 'pub enum RedeemDest') + fw.top_fn(b, 'redeem_dest') + '}\n'
            'pub mod eth_vault { use sha3::{Digest, Keccak256};\n'
            + 'pub type Address = [u8; 20];\n' + ''.join(fw.top_fn(e, n) for n in ['keccak', 'hex_lower', 'address_text', 'parse_address'])
            + '}\n'
            'pub mod bridge_assets {\n'
            + typed(a, 'pub enum ChainView') + typed(a, 'pub enum DepositOpsec') + typed(a, 'pub enum AddressKind')
            + 'impl AddressKind {\n' + claims + '}\n' + typed(a, 'pub struct BridgeCoin') + table + fw.top_fn(a, 'by_address') + '}\n'
            'pub mod cashout_ticket {\n' + kinds
            + ''.join(fw.top_fn(k, n) for n in ['request_slot', 'usdm_ledger_of', 'coin_ledger_of', 'parse_request_slot']) + door + '}\n'
            'pub mod peg_pool {\n' + ''.join(const(t['pool'], n) for n in ['COIN_BTC_DENOMS', 'COIN_XMR_DENOMS']) + '}\n'
            'pub mod peg {\n' + ''.join(const(p, n) for n in peg_ids)
            + 'pub struct PegLedger;\nimpl PegLedger {\n' + fw.method(p, 'peg_out_asset_for') + '}\n}\n'
            + MAIN.replace('//READS', reads(t)))
    return prog


def reads(t):
    """W1 to W3: the door's caller, the executor's gate and the drain pin, read as text from the revision."""
    rpc, node, pins = t['rpc'], t['node'], t['pins']
    tk = handler(rpc, '/peg_out_ticket')
    w1 = ('crate::cashout_ticket::slot_for_destination(&redeem_to, coin_burn)' in tk and 'Err(code) => return (200, err_json(code)),' in tk
          and 'address: slot.clone(),' in tk and 'by_address(&redeem_to)' not in tk)
    ex = fw.method(node, 'execute_peg_out_burn_verified')
    gate = ex.find('if crate::cashout_ticket::parse_request_slot(&String::from_utf8_lossy(redeem_to)).is_none() {')
    after = ex[gate:gate + 300] if gate >= 0 else ''
    coin = ex.find('let coin = crate::cashout_ticket::coin_ledger_of(')
    release = ex.find('self.peg.peg_out_release(')
    w2 = gate >= 0 and 'return crate::peg::PegOutcome::BadRequest;' in after and 0 <= gate < coin and gate < release
    drain = fw.grab(pins, r'^fn peg_out_release_requires_a_valid_burn_carrier_no_drain\(\).*?^}\n', 'the drain pin')
    w3 = 'crate::cashout_ticket::KIND_BTC.as_bytes(),' in drain and 'address_for_test_seed' not in drain
    return f'let reads = [{str(w1).lower()}, {str(w2).lower()}, {str(w3).lower()}];'


MAIN = r'''
use bridge_assets::{AddressKind, COINS};
use cashout_ticket::*;
use zcash_address::unified::{Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::NetworkType;

fn row_of(kind: AddressKind) -> &'static bridge_assets::BridgeCoin { COINS.iter().find(|c| c.address_kind == kind).expect("a row of the kind") }

fn xmr(net: u8, id: Option<[u8; 8]>) -> String {
    let mut p = vec![net];
    p.extend_from_slice(&[7u8; 32]);
    p.extend_from_slice(&[9u8; 32]);
    if let Some(i) = id { p.extend_from_slice(&i); }
    let h = eth_vault::keccak(&p); // Monero's checksum is the same Keccak-256
    p.extend_from_slice(&h[..4]);
    bridge::cn_base58_encode(&p)
}

fn zec(net: NetworkType) -> String {
    zcash_address::unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard([3u8; 43]))]).expect("an Orchard-only unified address").encode(&net)
}

fn main() {
    //READS
    let mut fails = 0;
    let mut say = |ok: bool, what: &str, detail: String| {
        println!("{} {what}{}", if ok { "PASS" } else { "FAIL" }, if ok { String::new() } else { format!(": {detail}") });
        if !ok { fails += 1; }
    };
    // the destinations a testnet node pays, by coin
    let payable: Vec<(String, AddressKind, bridge::RedeemDest)> = vec![
        ("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".into(), AddressKind::NativeRest, bridge::RedeemDest::Bitcoin),
        ("tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c".into(), AddressKind::NativeRest, bridge::RedeemDest::Bitcoin),
        ("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn".into(), AddressKind::NativeRest, bridge::RedeemDest::Bitcoin),
        (xmr(53, None), AddressKind::Monero, bridge::RedeemDest::Monero),
        (xmr(54, Some([1u8; 8])), AddressKind::Monero, bridge::RedeemDest::Monero),
        ("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed".into(), AddressKind::Ethereum, bridge::RedeemDest::Ethereum),
        ("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed".into(), AddressKind::Ethereum, bridge::RedeemDest::Ethereum),
        ("So11111111111111111111111111111111111111112".into(), AddressKind::Solana, bridge::RedeemDest::Solana),
        (zec(NetworkType::Test), AddressKind::Zcash, bridge::RedeemDest::Zcash),
    ];
    // destinations on another network than this node's: refused by the decider's own code
    let other: Vec<(String, &str)> = vec![
        ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".into(), "BAD_REQUEST:REDEEM_TO_OTHER_BITCOIN_NETWORK"),
        ("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2".into(), "BAD_REQUEST:REDEEM_TO_OTHER_BITCOIN_NETWORK"),
        (xmr(18, None), "BAD_REQUEST:REDEEM_TO_OTHER_MONERO_NETWORK"),
        (zec(NetworkType::Main), "BAD_REQUEST:REDEEM_TO_OTHER_ZCASH_NETWORK"),
    ];
    // strings no coin row pays: a typo, another chain, a kind's own text, nothing
    let unknown: Vec<String> = ["doge1qxyzexampleexampleexample", "ticket:doge", "ticket:btc", "ticket:coin:eth", "", "   ",
        "0x0000000000000000000000000000000000000000", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsy", "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfm"]
        .iter().map(|s| s.to_string()).collect();
    if cfg!(coinonly) {
        let eth = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        let (usdm, coin) = (slot_for_destination(eth, false), slot_for_destination(eth, true));
        say(usdm == Err("NO_USDM_LEDGER") && coin == Ok(KIND_COIN_ETH.to_string()),
            "R3: a coin held only as a coin: its USDm cash-out is refused (NO_USDM_LEDGER), its coin note's burn seals its coin kind",
            format!("{usdm:?} {coin:?}"));
        std::process::exit(i32::from(fails > 0));
    }
    // CALIBRATION: every fixture is what it claims, by the revision's own decider
    let cal = payable.iter().all(|(a, _, d)| bridge::redeem_dest(a) == Ok(*d)) && other.iter().all(|(a, c)| bridge::redeem_dest(a) == Err(*c))
        && unknown.iter().all(|a| bridge::redeem_dest(a).is_err());
    say(cal, "CALIBRATION: each payable, other-network and unknown destination is read so by `bridge::redeem_dest`",
        payable.iter().map(|(a, _, _)| format!("{:?}", bridge::redeem_dest(a))).collect::<Vec<_>>().join(" "));
    let mut d1 = Vec::new();
    for (a, kind, _) in &payable {
        let row = row_of(*kind);
        let (usdm, coin) = (slot_for_destination(a, false), slot_for_destination(a, true));
        let want_usdm = row.psm_ledger.map(|_| request_slot(row));
        let ok = usdm.as_ref().ok().cloned() == want_usdm && coin.as_deref() == Ok(row.coin_kind)
            && usdm.as_ref().map_or(true, |s| parse_request_slot(s) == Some(*kind == AddressKind::Monero)
                && peg::PegLedger::peg_out_asset_for(s) == row.psm_ledger && usdm_ledger_of(s) == row.psm_ledger)
            && coin.as_ref().is_ok_and(|s| parse_request_slot(s) == Some(*kind == AddressKind::Monero)
                && coin_ledger_of(s) == Some(row.coin_ledger) && peg::PegLedger::peg_out_asset_for(s) == Some(row.coin_ledger));
        if !ok { d1.push(format!("{} {usdm:?} {coin:?}", row.ticker)); }
    }
    say(d1.is_empty(), "D1: each payable destination seals its own row's kind (USDm and coin), read back by every reader to that row's ledger",
        d1.join("; "));
    let d2: Vec<String> = payable.iter().filter(|(a, k, _)| bridge_assets::by_address(a).address_kind != *k).map(|(a, _, _)| a.clone()).collect();
    say(d2.is_empty(), "D2: the table's row (`by_address`) is the coin `redeem_dest` pays for every payable destination", d2.join(" "));
    let r1: Vec<String> = other.iter().flat_map(|(a, c)| [false, true].map(|coin| (a, c, coin, slot_for_destination(a, coin))))
        .filter(|(_, c, _, got)| *got != Err(**c)).map(|(a, c, coin, got)| format!("{a} coin={coin} {got:?} want {c}")).collect();
    say(r1.is_empty(), "R1: a destination on another network is refused by the decider's own code, both burns; no slot is sealed", r1.join("; "));
    let r2: Vec<String> = unknown.iter().flat_map(|a| [false, true].map(|coin| (a, coin, slot_for_destination(a, coin))))
        .filter(|(_, _, got)| *got != Err("BAD_REQUEST:REDEEM_TO_UNPAYABLE")).map(|(a, coin, got)| format!("{a:?} coin={coin} {got:?}")).collect();
    say(r2.is_empty(), "R2: a destination no coin row pays is refused (REDEEM_TO_UNPAYABLE), both burns; never sealed as Bitcoin's kind",
        r2.join("; "));
    // E1: the executor's gate refuses every string that is not a kind (an address, as the drain pin passed, or garbage) and every
    // kind no row names; it passes every kind the door seals
    let not_kinds: Vec<&String> = payable.iter().map(|(a, _, _)| a).chain(other.iter().map(|(a, _)| a))
        .chain(unknown.iter().filter(|s| !COINS.iter().any(|c| (c.psm_ledger.is_some() && c.usdm_kind == s.as_str()) || c.coin_kind == s.as_str())))
        .collect();
    let e1_in: Vec<String> = not_kinds.iter().filter(|s| parse_request_slot(s).is_some()).map(|s| s.to_string()).collect();
    let e1_out: Vec<&str> = COINS.iter().flat_map(|c| [Some(c.coin_kind), c.psm_ledger.map(|_| c.usdm_kind)]).flatten()
        .filter(|s| parse_request_slot(s).is_none()).collect();
    say(e1_in.is_empty() && e1_out.is_empty() && parse_request_slot("ticket:doge").is_none() && peg::PegLedger::peg_out_asset_for("ticket:doge").is_none(),
        "E1: the executor's gate (`parse_request_slot`) refuses every address and unknown kind, and passes every kind the door seals",
        format!("let in {e1_in:?}, kept out {e1_out:?}"));
    let names = ["W1: `/peg_out_ticket` seals the door's slot and answers the door's refusal; it reads no destination itself",
        "W2: the executor refuses a slot no row names before it reads the coin ledger or prices the release",
        "W3: the drain pin passes a real kind, so its refusal is still the burn proof's"];
    for (ok, name) in reads.iter().zip(names) { say(*ok, name, "not in the revision's text".into()); }
    std::process::exit(i32::from(fails > 0));
}
'''

SABOTAGE = {
    'no-dest-gate': [('ticket', '    crate::bridge::redeem_dest(redeem_to)?;\n', '')],
    'no-usdm-check': [('ticket', '    if row.psm_ledger.is_none() {\n        return Err("NO_USDM_LEDGER");', '    if false {\n        return Err("NO_USDM_LEDGER");')],
    'coin-seals-usdm': [('ticket', '        return Ok(row.coin_kind.to_string());', '        return Ok(request_slot(row));')],
    'usdm-seals-btc': [('ticket', '    Ok(request_slot(row))\n}', '    Ok(KIND_BTC.to_string())\n}')],
    'dest-error-swallowed': [('ticket', '    crate::bridge::redeem_dest(redeem_to)?;\n', '    let _ = crate::bridge::redeem_dest(redeem_to);\n')],
    'handler-reads-address': [('rpc', '            let slot = match crate::cashout_ticket::slot_for_destination(&redeem_to, coin_burn) {',
                               '            let _row = crate::bridge_assets::by_address(&redeem_to);\n'
                               '            let slot = match crate::cashout_ticket::slot_for_destination(&redeem_to, coin_burn) {')],
    'handler-ignores-refusal': [('rpc', '                Err(code) => return (200, err_json(code)),\n            };\n            let mut envelopes',
                                 '                Err(_) => crate::cashout_ticket::KIND_BTC.to_string(),\n            };\n            let mut envelopes')],
    'no-executor-gate': [('node', '        if crate::cashout_ticket::parse_request_slot(&String::from_utf8_lossy(redeem_to)).is_none() {\n'
                                  '            eprintln!("[peg-out] ⛔ BAD_REQUEST at gate {}: {}", 1, "the request slot names no coin row\'s kind");\n'
                                  '            return crate::peg::PegOutcome::BadRequest;\n        }\n', '')],
    'executor-gate-logs-only': [('node', '            eprintln!("[peg-out] ⛔ BAD_REQUEST at gate {}: {}", 1, "the request slot names no coin row\'s kind");\n'
                                         '            return crate::peg::PegOutcome::BadRequest;\n',
                                 '            eprintln!("[peg-out] ⛔ BAD_REQUEST at gate {}: {}", 1, "the request slot names no coin row\'s kind");\n')],
    'drain-pin-address': [('pins', '        crate::cashout_ticket::KIND_BTC.as_bytes(),',
                           '        crate::btc_tx::address_for_test_seed(crate::bridge::btc_hrp(), b"attacker-drain").as_bytes(),')],
    'slot-reader-any-ticket': [('ticket', "        .find(|c| (c.psm_ledger.is_some() && c.usdm_kind == slot) || c.coin_kind == slot)\n"
                                          "        .map(|c| c.address_kind == crate::bridge_assets::AddressKind::Monero)\n}",
                                "        .find(|c| (c.psm_ledger.is_some() && c.usdm_kind == slot) || c.coin_kind == slot)\n"
                                "        .map(|c| c.address_kind == crate::bridge_assets::AddressKind::Monero)\n"
                                "        .or(slot.starts_with(KIND_PREFIX).then_some(false))\n}")],
}


def run(rev='WORK', sabotage=''):
    t = time.monotonic()
    externs = []
    for name, (file, digest) in ARCHIVES.items():
        p = PIN / file
        if hashlib.sha256(p.read_bytes()).hexdigest()[:16] != digest:
            print(f'the {name} archive is not the pinned one')
            return 2
        externs += ['--extern', f'{name}={p}']
    progs = {'c': build(rev, sabotage), 'v': build(rev, sabotage, coinonly=True)}
    env = {'PATH': '/usr/bin:/bin', 'MONEROUSD_NET': 'testnet'}
    code = 0
    with tempfile.TemporaryDirectory() as tmp:
        jobs = []
        for out, prog in progs.items():
            Path(tmp, out + '.rs').write_text(prog)
            cfg = ['--cfg', 'coinonly'] if out == 'v' else []
            jobs.append((out, subprocess.Popen(['rustc', '+1.89', '--edition=2021', '-O', *cfg, '-L', 'dependency=' + str(PIN), *externs,
                                                out + '.rs', '-o', out], cwd=tmp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)))
        for out, job in jobs:
            _, err = job.communicate(timeout=180)
            if job.returncode:
                print('\n'.join(l for l in err.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
                return 2
        for out in progs:
            r = subprocess.run(['./' + out], cwd=tmp, capture_output=True, text=True, timeout=20, env=env)
            print(r.stdout, end='')
            if r.returncode not in (0, 1):
                print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
            code = max(code, r.returncode)
    print(f'Isolated only {rev} exit {code} {int((time.monotonic() - t) * 1000)} ms (the taproot tweak and the environment SIMULATED; '
          f'Zcash, Solana, SHA-256 and Keccak the pinned archives\' own)')
    return code


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
