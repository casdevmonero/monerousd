"""A-F355: one foreign deposit mints once across every door, by the fold alone (lane claude-bridge, 2026-12-15).

The ledger's rule is one deposit pays once across every asset (`PegLedger::wrapped_deposit_minted` reads the deposit's own id; a
coin note's mint inserts both its per-asset key and that id). The fold's one-time nullifiers did not hold it: a USDm mint
(`Class::PegIn`) and a unit (`Class::UnitOpen`) retire `one_time_id_nf(ONE_TIME_DEPOSIT, deposit_id)`, while a coin note's mint
(`Class::WrappedMint`) retired only its per-asset key. The ledger's set drops an id at the deposit's sweep (A-F114) and a joiner
adopts only the recent ring, so on such a node the fold is the only guard; a refused mint leaves its block grafted. One
deposit's mint through the other door was refused by a node that held the id and minted by one that did not: the coin ledger's
digests split. Now the coin note's mint retires both (`peg::wrapped_mint_one_time_nfs`).

Extracted byte for byte from the revision: the PegIn, WrappedMint and UnitOpen arms of `chain_object::object_own_nullifiers`
(their decoded header handed in), `one_time_id_nf`, `ONE_TIME_DEPOSIT`, `wrapped_deposit_key`, `deposit_id_for_reserve_address`,
`wrapped_mint_one_time_nfs` where it exists, and the ledger's `wrapped_deposit_minted` and `deposit_minted`. SIMULATED:
`cover::canonical_tag_of_hash` (Poseidon2 has no pinned archive here; every claim compares tags for equality, which a
deterministic map keeps), the decoded headers, the fold (a record is admitted when none of its own tags is retired, then retires
them all, as the canonical fold refuses a second carrier) and each node's ledger set (the inserts read as text, W4). The publisher
lays exactly these tags (W2) and the fold reads them as one-time tags (W3), read as text.

usage: python3 -I -B tools/net/deposit_once.py [WORK | <rev>] [sabotage]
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
    'key-only': [('peg', '    [one_time_id_nf(ONE_TIME_DEPOSIT, &wrapped_deposit_key(asset_id, deposit_id)), one_time_id_nf(ONE_TIME_DEPOSIT, deposit_id)]',
                  '    [one_time_id_nf(ONE_TIME_DEPOSIT, &wrapped_deposit_key(asset_id, deposit_id)), one_time_id_nf(ONE_TIME_DEPOSIT, &wrapped_deposit_key(asset_id, deposit_id))]')],
    'base-under-other-kind': [('peg', 'one_time_id_nf(ONE_TIME_DEPOSIT, deposit_id)]', 'one_time_id_nf(ONE_TIME_DEPOSIT + 1, deposit_id)]')],
    'base-keyed-by-asset': [('peg', 'one_time_id_nf(ONE_TIME_DEPOSIT, deposit_id)]', 'one_time_id_nf(ONE_TIME_DEPOSIT, &wrapped_deposit_key(asset_id ^ 1, deposit_id))]')],
    'arm-drops-base': [('chain', '            vec![key, base, h.slot_tag]', '            vec![key, h.slot_tag]')],
    'arm-drops-key': [('chain', '            vec![key, base, h.slot_tag]', '            vec![base, h.slot_tag]')],
    'unit-drops-base': [('chain', '                crate::peg::one_time_id_nf(crate::peg::ONE_TIME_DEPOSIT, &t.base_deposit_id),\n', '')],
    'lane-not-own': [('node', '        let Some(own) = crate::chain_object::object_own_nullifiers(&tx.blob) else {\n            return false;\n        };\n        if own.is_empty() {',
                      '        let Some(own) = crate::chain_object::object_own_nullifiers(&tx.blob).map(|o| o.into_iter().take(1).collect::<Vec<_>>()) else {\n            return false;\n        };\n        if own.is_empty() {')],
    'ledger-per-asset-only': [('peg', '        self.confidential_deposit_ids.contains(deposit_id) || self.confidential_deposit_ids.contains(&wrapped_deposit_key(asset_id, deposit_id))',
                               '        self.confidential_deposit_ids.contains(&wrapped_deposit_key(asset_id, deposit_id))')],
}


def arm(fn_text, cls):
    m = re.search(r'^        Class::' + cls + r' => \{\n(.*?)\n        \}\n', fn_text, re.M | re.S)
    if not m:
        raise ValueError(f'no {cls} arm in object_own_nullifiers')
    return m.group(1)


def build(rev, sabotage=''):
    t = {k: fw.src(rev, NODE + f) for k, f in {'peg': 'peg.rs', 'chain': 'chain_object.rs', 'node': 'node.rs'}.items()}
    for path, find, repl in SABOTAGE.get(sabotage, []):
        if t[path].count(find) != 1:
            raise ValueError(f'sabotage {sabotage!r}: its text is not in {path} exactly once')
        t[path] = t[path].replace(find, repl)
    p, c, n = t['peg'], t['chain'], t['node']
    own = fw.top_fn(c, 'object_own_nullifiers')
    pegin = arm(own, 'PegIn').replace('crate::peg_in_tx::decode(payload)?.0', 'h.clone()')
    wrapped = arm(own, 'WrappedMint').replace('crate::wrapped_mint_tx::decode(payload)?.0', 'h.clone()')
    unit = (arm(own, 'UnitOpen').replace('crate::unit_open_tx::UnitOpenTx::decode(payload)?', 't.clone()')
            .replace('crate::peg_in_tx::decode(&t.peg_in)?.0', 't.peg_in.clone()'))
    for body, what in [(pegin, 'PegIn'), (wrapped, 'WrappedMint'), (unit, 'UnitOpen')]:
        if 'decode(' in body:
            raise ValueError(f'the {what} arm decodes something the stand-in header does not hand in')
    ledger = fw.method(p, 'wrapped_deposit_minted') + fw.method(p, 'deposit_minted')
    # W2 to W4, read as text
    lay = fw.method(n, 'lay_object_lane')
    w2 = ('let Some(own) = crate::chain_object::object_own_nullifiers(&tx.blob) else {' in lay
          and 'crate::cover::pad_tx_nullifiers_to_fixed(&own, tx.id.as_bytes())' in lay)
    roles = fw.top_fn(c, 'object_tag_roles')
    w3 = re.search(r'\|\s*Class::WrappedMint\b', roles) is not None and re.search(r'\|\s*Class::PegIn\b', roles) is not None
    wm = fw.method(p, 'wrapped_mint_confidential')
    pin = fw.method(p, 'peg_in_confidential_for')
    w4 = ('self.confidential_deposit_ids.insert(dep_key);' in wm and 'self.confidential_deposit_ids.insert(deposit_id);' in wm
          and 'self.confidential_deposit_ids.insert(deposit_id);' in pin and 'if self.wrapped_deposit_minted(asset_id, &deposit_id) {' in wm)
    prog = ('#![allow(dead_code, unused_imports, unused_variables)]\n'
            'pub mod cover { // SIMULATED: Poseidon2 has no pinned archive; a deterministic map keeps every equality\n'
            '    pub fn canonical_tag_of_hash(h: &[u8; 32]) -> [u8; 32] { let mut o = *h; o[0] ^= 0x5c; o } }\n'
            'pub mod peg {\n'
            + fw.grab(p, r'^pub fn deposit_id_for_reserve_address\(.*?^}\n', 'deposit_id_for_reserve_address')
            + fw.top_fn(p, 'wrapped_deposit_key') + fw.top_fn(p, 'one_time_id_nf')
            + fw.grab(p, r'^pub const ONE_TIME_DEPOSIT: u8 = \d+;\n', 'ONE_TIME_DEPOSIT')
            + fw.optional(fw.top_fn, p, 'wrapped_mint_one_time_nfs')
            + '// SIMULATED: the ledger\'s replay set alone\n'
              'pub struct PegLedger { pub confidential_deposit_ids: std::collections::HashSet<[u8; 32]> }\n'
              'impl PegLedger {\n' + ledger + '}\n}\n'
            '// SIMULATED: the decoded headers the arms read\n'
            '#[derive(Clone)] pub struct PegInH { pub deposit_id: [u8; 32], pub slot_tag: [u8; 32] }\n'
            '#[derive(Clone)] pub struct WrappedH { pub asset_id: u32, pub deposit_id: [u8; 32], pub slot_tag: [u8; 32] }\n'
            '#[derive(Clone)] pub struct UnitOpenT { pub peg_in: PegInH, pub base_deposit_id: [u8; 32] }\n'
            'pub fn pegin_own(h: &PegInH) -> Option<Vec<[u8; 32]>> { Some({\n' + pegin + '\n}) }\n'
            'pub fn wrapped_own(h: &WrappedH) -> Option<Vec<[u8; 32]>> { Some({\n' + wrapped + '\n}) }\n'
            'pub fn unit_own(t: &UnitOpenT) -> Option<Vec<[u8; 32]>> { Some({\n' + unit + '\n}) }\n'
            + MAIN.replace('//READS', f'let reads = [{str(w2).lower()}, {str(w3).lower()}, {str(w4).lower()}];'))
    return prog


MAIN = r'''
use std::collections::HashSet;

// one mint as it reaches the fold and the ledger: its own tags, and what the ledger checks and inserts (W4)
#[derive(Clone)]
struct Mint { name: String, own: Vec<[u8; 32]>, door: Door }
#[derive(Clone, Copy, PartialEq)]
enum Door { Usdm([u8; 32]), Coin(u32, [u8; 32]), Unit([u8; 32], [u8; 32]) }

fn slot(seed: u8) -> [u8; 32] { [seed; 32] }

fn usdm(d: [u8; 32], s: u8) -> Mint { Mint { name: "USDm".into(), own: pegin_own(&PegInH { deposit_id: d, slot_tag: slot(s) }).unwrap(), door: Door::Usdm(d) } }
fn coin(asset: u32, d: [u8; 32], s: u8) -> Mint {
    Mint { name: format!("coin{asset}"), own: wrapped_own(&WrappedH { asset_id: asset, deposit_id: d, slot_tag: slot(s) }).unwrap(), door: Door::Coin(asset, d) }
}
fn unit(d: [u8; 32], s: u8) -> Mint {
    // a unit's own peg-in id is its own; its base is the Bitcoin deposit's
    let mut own_id = d;
    own_id[31] ^= 0xa5;
    Mint { name: "unit".into(), own: unit_own(&UnitOpenT { peg_in: PegInH { deposit_id: own_id, slot_tag: slot(s) }, base_deposit_id: d }).unwrap(), door: Door::Unit(own_id, d) }
}

// SIMULATED: the canonical fold — admitted when no own tag is retired and the tags are distinct, then retires them
fn fold(retired: &mut HashSet<[u8; 32]>, m: &Mint) -> bool {
    let distinct = m.own.iter().collect::<HashSet<_>>().len() == m.own.len();
    let ok = distinct && m.own.iter().all(|t| !retired.contains(t));
    if ok { retired.extend(m.own.iter().copied()); }
    ok
}

// the ledger's own check at apply, by the revision's functions; true = it mints
fn ledger_mints(l: &mut peg::PegLedger, m: &Mint) -> bool {
    match m.door {
        Door::Usdm(d) => { if l.deposit_minted(&d) { return false; } l.confidential_deposit_ids.insert(d); true }
        Door::Coin(a, d) => {
            if l.wrapped_deposit_minted(a, &d) { return false; }
            l.confidential_deposit_ids.insert(peg::wrapped_deposit_key(a, &d));
            l.confidential_deposit_ids.insert(d);
            true
        }
        Door::Unit(own, base) => { if l.deposit_minted(&own) || l.deposit_minted(&base) { return false; } l.confidential_deposit_ids.insert(own); l.confidential_deposit_ids.insert(base); true }
    }
}

fn main() {
    //READS
    let mut fails = 0;
    let mut say = |ok: bool, what: &str, detail: String| {
        println!("{} {what}{}", if ok { "PASS" } else { "FAIL" }, if ok { String::new() } else { format!(": {detail}") });
        if !ok { fails += 1; }
    };
    let d = peg::deposit_id_for_reserve_address("tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c");
    let e = peg::deposit_id_for_reserve_address("So11111111111111111111111111111111111111112");
    // the doors one deposit can reach: USDm (its coin's USDm ledger), a coin note on each coin ledger, a unit
    let doors = |d: [u8; 32], s: u8| vec![usdm(d, s), coin(2, d, s + 1), coin(5, d, s + 2), unit(d, s + 3)];
    // CALIBRATION: every mint's own tags are distinct and name the deposit; the ledger alone refuses the second door
    let cal = doors(d, 10).iter().all(|m| m.own.iter().collect::<HashSet<_>>().len() == m.own.len());
    let mut l = peg::PegLedger { confidential_deposit_ids: HashSet::new() };
    let ledger_rule = ledger_mints(&mut l, &usdm(d, 1)) && !ledger_mints(&mut l, &coin(5, d, 2));
    say(cal && ledger_rule, "CALIBRATION: each mint's tags are distinct; a node holding the id refuses a coin note of a deposit USDm already minted",
        format!("distinct {cal} ledger {ledger_rule}"));
    // X1: every pair of doors, both orders, one deposit: the fold refuses the second
    let mut x1 = Vec::new();
    for (i, a) in doors(d, 20).iter().enumerate() {
        for (j, b) in doors(d, 40).iter().enumerate() {
            if i == j { continue; }
            let mut retired = HashSet::new();
            let first = fold(&mut retired, a);
            if !first || fold(&mut retired, b) { x1.push(format!("{} then {}", a.name, b.name)); }
        }
    }
    say(x1.is_empty(), "X1: one deposit through any two doors (USDm, a coin note on either coin ledger, a unit), either order: the fold refuses the second",
        x1.join(", "));
    // X2: the same door twice is refused, as before
    let x2: Vec<String> = doors(d, 60).iter().zip(doors(d, 80)).filter(|(a, b)| { let mut r = HashSet::new(); !fold(&mut r, a) || fold(&mut r, b) })
        .map(|(a, _)| a.name.clone()).collect();
    say(x2.is_empty(), "X2: one deposit through the same door twice is refused (a new slot tag changes nothing)", x2.join(", "));
    // X4: a coin note minted before this rule retired only its per-asset key (the old arm, built here from the same functions): the
    // same coin note under this rule is still refused, by that key
    let old_rule = Mint { name: "coin5 (old rule)".into(), own: vec![peg::one_time_id_nf(peg::ONE_TIME_DEPOSIT, &peg::wrapped_deposit_key(5, &d)), slot(90)],
        door: Door::Coin(5, d) };
    let mut r4 = HashSet::new();
    let x4 = fold(&mut r4, &old_rule) && !fold(&mut r4, &coin(5, d, 91));
    say(x4, "X4: a coin note minted under the earlier rule (its per-asset key alone) is not minted again under this one", String::new());
    // X3: different deposits through every door, one fold: all admitted, nothing refused that should not be
    let mut retired = HashSet::new();
    let id = |a: &str| peg::deposit_id_for_reserve_address(a);
    let mixed = [usdm(d, 120), coin(5, e, 121), unit(id("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"), 122),
        coin(2, id("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"), 123), usdm(id("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"), 124),
        coin(4, id("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed-other"), 125)];
    let x3 = mixed.iter().filter(|m| !fold(&mut retired, m)).map(|m| m.name.clone()).collect::<Vec<_>>();
    say(x3.is_empty(), "X3: distinct deposits through every door are all admitted (no deposit is refused for another's tags)", x3.join(", "));
    // N1: no two nodes disagree. A node holding the id (applied the first mint) and a node without it (joined past the ring, or the
    // deposit was swept): whenever the holder's ledger refuses the second mint, the fold refuses it first, so neither mints it
    let mut n1 = Vec::new();
    for (i, a) in doors(d, 140).iter().enumerate() {
        for (j, b) in doors(d, 160).iter().enumerate() {
            if i == j { continue; }
            let mut retired = HashSet::new();
            fold(&mut retired, a);
            let mut holder = peg::PegLedger { confidential_deposit_ids: HashSet::new() };
            ledger_mints(&mut holder, a);
            let mut joiner = peg::PegLedger { confidential_deposit_ids: HashSet::new() };
            let admitted = fold(&mut retired, b);
            let (h, j2) = (admitted && ledger_mints(&mut holder, b), admitted && ledger_mints(&mut joiner, b));
            if h != j2 || j2 { n1.push(format!("{} then {}: holder mints {h}, joiner mints {j2}", a.name, b.name)); }
        }
    }
    say(n1.is_empty(), "N1: a node holding the deposit's id and one without it never disagree; neither mints one deposit twice", n1.join("; "));
    // B1: balances. Custody holds one deposit of V (the independent figure: the watched foreign balance). Each node's books add V to
    // the paying ledger's reserve and V's worth to its minted side for each mint they apply. After any two doors, on the node that
    // holds the id and on the one that does not, the books claim exactly V against the deposit, so reserve equals custody, and the
    // two nodes' books agree.
    const V: u128 = 1_000_000;
    let mut b1 = Vec::new();
    for (i, a) in doors(d, 180).iter().enumerate() {
        for (j, b) in doors(d, 200).iter().enumerate() {
            if i == j { continue; }
            let mut retired = HashSet::new();
            let (mut holder, mut joiner) = (peg::PegLedger { confidential_deposit_ids: HashSet::new() }, peg::PegLedger { confidential_deposit_ids: HashSet::new() });
            let (mut h_books, mut j_books) = (0u128, 0u128);
            // the first mint: applied on both (the joiner held its id once, then lost it to a sweep or a ring jump)
            if fold(&mut retired, a) && ledger_mints(&mut holder, a) { h_books += V; j_books += V; }
            joiner.confidential_deposit_ids.clear();
            if fold(&mut retired, b) {
                if ledger_mints(&mut holder, b) { h_books += V; }
                if ledger_mints(&mut joiner, b) { j_books += V; }
            }
            let custody = V;
            if h_books != custody || j_books != custody {
                b1.push(format!("{} then {}: custody {custody}, holder's books {h_books}, joiner's books {j_books}", a.name, b.name));
            }
        }
    }
    say(b1.is_empty(), "B1: after one deposit through any two doors, each node's books claim exactly the custody balance against it, and the nodes agree",
        b1.join("; "));
    let names = ["W2: the publisher lays exactly the object's own tags on its lane (`lay_object_lane`)",
        "W3: the fold reads a mint's tags as one-time tags (`object_tag_roles`)",
        "W4: the ledger inserts what this proof models: both keys at a coin note's mint, the id at a USDm mint, the check at the coin door"];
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
    prog = build(rev, sabotage)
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
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t) * 1000)} ms (Poseidon2 tag map, headers, fold and ledger '
          f'set SIMULATED; blake3 the pinned archive\'s own)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
