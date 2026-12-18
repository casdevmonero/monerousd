#!/usr/bin/env python3
"""A-F341 v15 (lane claude-bridge, 2026-12-15; Codex review of 1393135d4, REVIEW 1a8afc2183517fad) — isolated proof that a coin lane's
settlement record lost beside its book recovers on independent evidence with no new customer payment: a transaction this node itself
made in this run, shown final by its own source.

Why that is evidence. A record is read once, at open, so it is lost only between runs. Every leg the book dropped before was paid
in a block this node's source showed final before this run began. A transaction first made in this run was mined after all of them,
so a source that shows it final has reached past the lost high-water mark. "First made in this run" is what each lane guarantees:
  ZEC  a slot is only ever a round this node proposed in this run (its PCZT, with fresh randomness, built here);
  SOL  a slot is only ever a round this node started in this run, and its id is the signature it aggregated from this run's nonces;
  ETH  a payout this node sends is signed with a nonce the OS freshened for it (RFC 6979 with added entropy,
       eth_vault::sign_fresh): a plain signature is deterministic, so a lagging source's stale nonce could rebuild an earlier run's
       transaction byte for byte. Ethereum takes any valid nonce: the fee, the cap and the balance a sender must hold are unchanged.
       (An ETH hand-over is never sent while the floor is unknown: its judge reads the floor.)
A KNOWN floor is left where it is: an own transaction tells nothing of payments, and a floor raised past a hand-over's reading block
refuses that hand-over (eth_payout's judge), so a reverted one could never be sent again.

Extracted from the revision: node_files.rs RECORD_MARK, BOOK_MARK, SettleRecord, read_settle_floor, recovered_from_mark, book_mark,
write_settle_floor, SettleFloor (struct and impl); chain_object.rs decode_exact; eth_payout.rs own_final; eth_vault.rs its
curve and keccak imports, HALF_ORDER, low_s, keccak, scalar_of_secret, address_of_point, address_of_secret, sign, sign_fresh, recover;
eth_tx.rs the RLP helpers, Tx1559 (struct and impl) and tx_hash; the fixture key and Ethereum tooling's signed bytes beside them.
SIMULATED: the keystore (plain files in a fresh folder), the OS random source (a hash of a counter), the Ethereum source's receipts.
A revision without the v15 pieces gets stand-ins that do what its sites did: settled_own is settled, sign_fresh is the plain
deterministic sign, own_final reads nothing.

Claims:
  F1 a book with no record and no mark reads unknown (HELD)
  F2 a payment found by its tag or followed id (not this run's own transaction) keeps it unknown, `seen` growing
  F3 this run's own transaction final at 200 after payments seen at 250: the floor is known at 250 (everything seen since) and
     DURABLE at once: a restart right after, before any book write, reads 250; the book's mark written at the next save recovers
     it if the record is lost again (Codex review of 1253e4617, REVIEW 75a86fb22a5c018f)
  F4 a known floor: an own transaction below or above it leaves it where it is (a found payment still raises it)
  F5 ETH's own sends: sixteen keys, each signing one transaction twice with sign_fresh, give two different signed transactions
     (two hashes), each recovering by the contract's own rules (v 27 or 28, s in the lower half) to the sender over the same
     digest, with the plain sign's fee and cost; the plain sign stays deterministic
  F8 the hold lifts only once the known floor is on disk: a record that cannot be written leaves it unknown (HELD), in memory
     and after a restart; the next own transaction, once the record can be written, makes it known and durable
  F7 the shared envelope: Tx1559::sign still gives the bytes and hash Ethereum's own tooling signed for the fixture call and
     deployment
  F6 ETH's own transaction is read final only at or below the finalized block: nothing sent, no receipt, or mined above it reads none
  SR the lanes' sites: ZEC and SOL create slots only for their own rounds; an own payout is a payment (settled) and this run's own
     transaction (settled_own), a ZEC hand-over only the latter, a found payment only the former; ETH signs its payouts with sign_fresh and its hand-overs plainly, both at the plain fee
     cap (twice the base fee plus the tip), settles its own payout sends with own_final and settled_own (never its hand-overs),
     its found payments with settled

Usage: floor_witness.py [WORK|<rev>] [sabotage: file:a=>>b|||...]
"""
import hashlib
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANE = str(HERE.parents[1])
NODE = 'monerousd-node-zkdag/src/'
FILES = {'files': NODE + 'node_files.rs', 'obj': NODE + 'chain_object.rs', 'eth': NODE + 'eth_payout.rs', 'sol': NODE + 'sol_payout.rs',
         'zec': NODE + 'zec_payout.rs', 'vault': NODE + 'eth_vault.rs', 'tx': NODE + 'eth_tx.rs'}
# Ethereum tooling's own bytes for the fixture transactions (eth_tx.rs's test reads the same files)
VECTORS = {'KEY': 'tx_key.hex', 'CALL': 'tx_call.hex', 'CALL_HASH': 'tx_call_hash.hex', 'CREATE': 'tx_create.hex'}
PIN = Path.home() / '.cargo-targets/speed5-tests-cov/pin/deps'
ARCHIVES = {
    'postcard': ('libpostcard-03669cb213008880.rlib', '2821253f71d0eebe'),
    'serde': ('libserde-fcc74e5b14a52b0f.rlib', '33b18ee2ba52c6e7'),
    'blake3': ('libblake3-085a4d32eca70f17.rlib', '7e67ad59d502f9af'),
    'k256': ('libk256-875eb4d3f08d0ba6.rlib', 'de57ec0ec9f0ee75'),
    'sha3': ('libsha3-14cfa783b85c2017.rlib', 'd90e5b0f8d6b20a8'),
}


def grab(text, pattern, what):
    m = re.search(pattern, text, re.M | re.S)
    if not m:
        raise ValueError(f'no {what}')
    return m.group(0)


def src(rev, path):
    if rev == 'WORK':
        return Path(LANE, path).read_text()
    return subprocess.check_output(['git', '-C', LANE, 'show', f'{rev}:{path}'], text=True, timeout=10)


def top_fn(text, name):
    return grab(text, r'^(?:pub(?:\(crate\))? )?fn ' + re.escape(name) + r'(?:<.*?>)?\(.*?^}\n', name)


def method(text, name):
    return grab(text, r'^    (?:pub )?fn ' + re.escape(name) + r'\(.*?^    }\n', name)


def optional(f, *a):
    try:
        return f(*a)
    except ValueError:
        return ''


PRELUDE = r'''#![allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

mod keystore {
    /// SIMULATED: the keystore's files are plain files here
    pub fn read_key_file(p: &std::path::Path) -> std::io::Result<Vec<u8>> { std::fs::read(p) }
    pub fn write_key_file(p: &std::path::Path, b: &[u8]) -> std::io::Result<()> { std::fs::write(p, b) }
}

mod chain_object {
//DECODE
}

mod oscall {
    thread_local! { static DRAWS: std::cell::Cell<u64> = std::cell::Cell::new(0); }
    /// SIMULATED: the OS random source (a hash of a counter: every draw differs)
    pub fn os_random(buf: &mut [u8]) -> std::io::Result<()> {
        let n = DRAWS.with(|d| { d.set(d.get() + 1); d.get() });
        blake3::Hasher::new_derive_key("sim os random").update(&n.to_le_bytes()).finalize_xof().fill(buf);
        Ok(())
    }
}

mod node_files {
    use std::collections::BTreeMap;
//FLOOR
}

mod eth_vault {
//VAULT
}

mod eth_tx {
    use crate::eth_vault::{keccak, Address};
//TX
}

mod eth {
    use std::collections::BTreeMap;
    pub struct Receipt { pub block_number: u64, pub success: bool }
    /// SIMULATED Ethereum source: the block each transaction was mined at
    #[derive(Default)]
    pub struct EthRpc { pub receipts: BTreeMap<[u8; 32], u64> }
    impl EthRpc {
        pub fn receipt(&self, h: &[u8; 32]) -> Result<Option<Receipt>, String> { Ok(self.receipts.get(h).map(|b| Receipt { block_number: *b, success: true })) }
    }
//ETH
}

use node_files::{SettleFloor, SettleRecord};

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn unhex(s: &str) -> Vec<u8> { let s = s.trim().trim_start_matches("0x"); (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
//VECTORS
struct T { failed: u32 }
impl T {
    fn check(&mut self, name: &str, ok: bool, what: String) {
        println!("{} {name}: {what}", if ok { "PASS" } else { "FAIL" });
        if !ok { self.failed += 1; }
    }
}

fn main() {
    let mut t = T { failed: 0 };
    let dir = std::env::temp_dir().join(format!("floor-witness-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let book = dir.join("coin-book.bin");
    std::fs::write(&book, b"the book").unwrap();

    let f = SettleFloor::open(&book);
    t.check("F1", f.reading().is_none(), format!("a book with no record and no mark reads unknown (HELD): {:?}", f.reading()));

    let mut f = SettleFloor::open(&book);
    f.settled(250);
    f.settled(240);
    t.check("F2", f.reading().is_none(), format!("payments found by tag or followed id (not this run's own) keep it unknown: {:?}", f.reading()));

    f.settled_own(200, &book);
    let known = f.reading();
    let restarted = SettleFloor::open(&book).reading();
    let written = f.write_before_book(&book) && f.write_book(&book, b"the book, rewritten").is_ok();
    std::fs::remove_file(book.with_extension("floor")).unwrap();
    let from_mark = SettleFloor::open(&book).reading();
    t.check("F3", known == Some(250) && restarted == Some(250) && written && from_mark == Some(250),
        format!("this run's own transaction final at 200 after payments seen at 250: known at {known:?}; a restart before any book write reads {restarted:?}; the record lost again after the next save, the book's mark recovers {from_mark:?}"));

    let jammed = dir.join("jammed-book.bin");
    std::fs::write(&jammed, b"another book").unwrap();
    std::fs::create_dir_all(jammed.with_extension("floor")).unwrap();
    let mut j = SettleFloor::open(&jammed);
    j.settled(90);
    j.settled_own(80, &jammed);
    let held = j.reading();
    let held_after = SettleFloor::open(&jammed).reading();
    std::fs::remove_dir_all(jammed.with_extension("floor")).unwrap();
    j.settled_own(95, &jammed);
    t.check("F8", held.is_none() && held_after.is_none() && j.reading() == Some(95) && SettleFloor::open(&jammed).reading() == Some(95),
        format!("an unwritable record keeps the hold: in memory {held:?}, after a restart {held_after:?}; the next own transaction once it can be written: {:?}, after a restart {:?}", j.reading(), SettleFloor::open(&jammed).reading()));

    let mut k = SettleFloor::known(300);
    k.settled_own(280, &book);
    let below = k.reading();
    k.settled_own(320, &book);
    let above = k.reading();
    k.settled(330);
    t.check("F4", below == Some(300) && above == Some(300) && k.reading() == Some(330),
        format!("a known floor: an own transaction below it leaves {below:?}, above it leaves {above:?}; a found payment at 330 raises it to {:?}", k.reading()));

    let (mut differ, mut recovers, mut plain_same, mut cost_same) = (0, 0, 0, 0);
    for i in 1..=16u8 {
        let key = [i; 32];
        let me = eth_vault::address_of_secret(&key).unwrap();
        let tx = eth_tx::Tx1559 { chain_id: 11_155_111, nonce: u64::from(i), max_priority_fee_per_gas: 2_000_000_000, max_fee_per_gas: 62_000_000_000,
                                  gas_limit: 180_000, to: Some([0xa1; 20]), value: 0, data: vec![0x01, i, 0x02] };
        let (a, b) = (tx.sign_fresh(&key).unwrap(), tx.sign_fresh(&key).unwrap());
        differ += u32::from(a != b && eth_tx::tx_hash(&a) != eth_tx::tx_hash(&b));
        let d = tx.signing_digest();
        let (s1, s2) = (eth_vault::sign_fresh(&key, &d).unwrap(), eth_vault::sign_fresh(&key, &d).unwrap());
        recovers += u32::from([s1, s2].iter().all(|(v, r, s)| eth_vault::recover(&d, *v, r, s) == Some(me)) && s1 != s2);
        plain_same += u32::from(tx.sign(&key) == tx.sign(&key) && eth_vault::sign(&key, &d) == eth_vault::sign(&key, &d));
        cost_same += u32::from(tx.max_cost_wei() == Some(180_000 * 62_000_000_000));
    }
    t.check("F5", differ == 16 && recovers == 16 && plain_same == 16 && cost_same == 16,
        format!("ETH's own sends, sixteen keys: two fresh signings differ (two hashes) {differ}/16; each recovers to its sender by the contract's rules {recovers}/16; the plain sign stays deterministic {plain_same}/16; the cost is the plain one {cost_same}/16"));
    let key: [u8; 32] = unhex(VEC_KEY).try_into().unwrap();
    let mut to = [0u8; 20];
    to[19] = 0xa1;
    let call = eth_tx::Tx1559 { chain_id: 31337, nonce: 7, max_priority_fee_per_gas: 1_500_000_000, max_fee_per_gas: 40_000_000_000, gas_limit: 250_000,
                                to: Some(to), value: 1_000_000_000_000_000, data: unhex("b214faa5fe3512ac7ec49225fb90a70a4c83f7ea31b092059f7d589a71e7e7865ba88a1e") };
    let raw = call.sign(&key).unwrap();
    let create = eth_tx::Tx1559 { nonce: 0, to: None, value: 0, data: unhex("60806040525f80fd"), ..call.clone() };
    let tooling = hex(&raw) == VEC_CALL && hex(&eth_tx::tx_hash(&raw)) == VEC_CALL_HASH && create.sign(&key).map(|r| hex(&r)) == Some(VEC_CREATE.to_string());
    t.check("F7", tooling, format!("Tx1559::sign gives the bytes and hash Ethereum's own tooling signed for the fixture call and deployment: {tooling}"));

    let mut rpc = eth::EthRpc::default();
    let none_sent = eth::own_final(&rpc, None, 700);
    let no_receipt = eth::own_final(&rpc, Some([5; 32]), 700);
    rpc.receipts.insert([5; 32], 701);
    let above = eth::own_final(&rpc, Some([5; 32]), 700);
    rpc.receipts.insert([5; 32], 700);
    let at = eth::own_final(&rpc, Some([5; 32]), 700);
    t.check("F6", none_sent.is_none() && no_receipt.is_none() && above.is_none() && at == Some(700),
        format!("ETH's own send: nothing sent {none_sent:?}, no receipt {no_receipt:?}, mined above the finalized block {above:?}; at it {at:?}"));

//SR
    let _ = std::fs::remove_dir_all(&dir);
    println!("{} failed", t.failed);
    std::process::exit(i32::from(t.failed > 0));
}
'''

OLD_OWN = '''    /// this revision has no own-transaction evidence: its sites called `settled`
    pub fn settled_own(&mut self, position: u64, _book: &std::path::Path) { self.settled(position); }
'''
UNWRITTEN_OWN = '''    /// this revision's own-transaction evidence wrote nothing (the record waited for the lane's next book write)
    pub fn settled_own(&mut self, position: u64, _book: &std::path::Path) { self.settled_own_unwritten(position); }
'''
OLD_ETH = '''    /// this revision never read its own send
    pub fn own_final(_rpc: &EthRpc, _sent: Option<[u8; 32]>, _n: u64) -> Option<u64> { None }
'''
OLD_FRESH = '''/// this revision signed every send deterministically
pub fn sign_fresh(secret: &[u8; 32], digest: &[u8; 32]) -> Option<(u8, [u8; 32], [u8; 32])> { sign(secret, digest) }
'''
OLD_TX_FRESH = '''    /// this revision signed every send deterministically
    pub fn sign_fresh(&self, secret: &[u8; 32]) -> Option<Vec<u8>> { self.sign(secret) }
'''


def reads(zec, sol, eth):
    """the lanes' sites, read from the revision"""
    zsettle, ztick = optional(method, zec, 'settle'), optional(method, zec, 'tick')
    # A-F359 v4: a move of the vault's part is its own proposal too, and settles apart (`poll_parts`) as a payout does: its own with
    # settled and settled_own, a found one with settled (a revision before it has neither)
    zpoll = optional(method, zec, 'poll_parts')
    zparts = (not zpoll or ('self.floor.settled(h); // CACHE-ONLY: this node\'s own issuance-hold floor\n                self.floor.settled_own(h, &book_path());' in zpoll
                            and 'self.floor.settled(h); // CACHE-ONLY: this node\'s own view shows a move of a part' in zpoll))
    z = (zec.count('self.slots.insert(') == 1 and 'self.slots.insert(id, Slot { round: r.clone(), since_ms: now_ms, sent: None, handover });' in ztick
         and ('made.extend(self.propose(node, k)' in ztick or 'made.extend(part.or_else(|| self.propose(node, k))' in ztick) and zparts
         and 'self.floor.settled(mined); // CACHE-ONLY: this node\'s own issuance-hold floor\n                self.floor.settled_own(mined, &book_path());' in zsettle
         and 'if let Some(h) = deep {\n                        self.floor.settled_own(h, &book_path());' in zsettle and 'self.floor.settled(h);' in zsettle)
    ssettle, sstart = optional(method, sol, 'settle'), optional(method, sol, 'start_round')
    s = (sol.count('self.slots.insert(') == 1 and 'self.slots.insert(r.id(), Slot {' in sstart and 'let mut r = self.propose(' in sstart
         and 'self.floor.settled(slot); // CACHE-ONLY: this node\'s own issuance-hold floor\n                self.floor.settled_own(slot, &book_path());' in ssettle
         and ssettle.count('self.floor.settled(slot);') == 2)
    epay, ehand = optional(method, eth, 'send_if_passing'), optional(method, eth, 'send_handover')
    erounds, ehs, ebook = optional(method, eth, 'settle_rounds'), optional(method, eth, 'settle_handovers'), optional(method, eth, 'settle_book')
    capped = all('max_fee_per_gas: base.saturating_mul(2).saturating_add(tip),' in m for m in (epay, ehand))
    fresh = (capped and 'let Some(raw) = tx.sign_fresh(&key) else { return };' in epay and 'tx.sign(&key)' not in epay
             and 'let Some(raw) = tx.sign(&key) else { return };' in ehand and 'sign_fresh' not in ehand
             and 'settled_own' not in ehs and 'own_final' not in ehs)
    e = (fresh and 'if let Some(b) = own_final(rpc, slot.sent, n) {\n                self.floor.settled_own(b, &self.book_path);' in erounds
         and 'self.floor.settled(*at);' in ebook)
    return z, s, e


def build(rev, sabotage=''):
    texts = {k: src(rev, v) for k, v in FILES.items()}
    for part in filter(None, sabotage.split('|||')):
        k, rest = part.split(':', 1)
        a, b = rest.split('=>>', 1)
        a, b = a.replace('\\n', '\n'), b.replace('\\n', '\n')
        if a not in texts[k]:
            raise SystemExit(f'sabotage text not found in {k}: {a!r}')
        texts[k] = texts[k].replace(a, b, 1)
    nfs, eth = texts['files'], texts['eth']
    i = nfs.index('pub fn read_settle_floor(')
    floor = (grab(nfs, r'^pub const RECORD_MARK: u8 = .*?;\n', 'RECORD_MARK') + grab(nfs, r'^pub const BOOK_MARK: u8 = .*?;\n', 'BOOK_MARK')
             + top_fn(nfs, 'read_settle_floor') + top_fn(nfs, 'book_mark') + top_fn(nfs, 'recovered_from_mark')
             + grab(nfs, r'^#\[derive\([^\n]*serde::Serialize[^\n]*\)\]\npub struct SettleRecord \{.*?^\}\n', 'SettleRecord')
             + top_fn(nfs, 'write_settle_floor')
             + grab(nfs, r'^#\[derive\(Debug, Default\)\]\npub struct SettleFloor \{.*?^\}\n', 'SettleFloor')
             # v16: the witness in flight and this node's own key for it (a revision before v16 has neither)
             + optional(grab, nfs, r'^#\[derive\(Debug, Clone, PartialEq, Eq\)\]\npub struct Witness \{.*?^\}\n', 'Witness')
             + optional(top_fn, nfs, 'witness_seed')
             # v16 review answer: the outstanding witness kept beside its record (a revision before it has neither)
             + optional(grab, nfs, r'^pub const WITNESS_MARK: u8 = .*?;\n', 'WITNESS_MARK') + optional(top_fn, nfs, 'restored_witness')
             # A-F354 v17: the coin's minted mark kept beside the book (a revision before it has none)
             + optional(top_fn, nfs, 'kept_minted_mark'))
    imp = grab(nfs, r'^impl SettleFloor \{.*?^\}\n', 'impl SettleFloor')
    if 'fn settled_own(' not in imp:
        imp = imp[:imp.rindex('}')] + OLD_OWN + '}\n'
    elif 'pub fn settled_own(&mut self, position: u64) {' in imp:
        imp = imp.replace('pub fn settled_own(&mut self, position: u64) {', 'pub fn settled_own_unwritten(&mut self, position: u64) {')
        imp = imp[:imp.rindex('}')] + UNWRITTEN_OWN + '}\n'
    floor += imp
    eth_part = top_fn(eth, 'own_final') if 'fn own_final(' in eth else OLD_ETH
    eth_part = eth_part.replace('fn own_final(', 'pub fn own_final(').replace('pub pub fn', 'pub fn')
    vt, tt = texts['vault'], texts['tx']
    vault = (grab(vt, r'^use k256::elliptic_curve::ops::Reduce;.*?^use sha3::\{Digest, Keccak256\};\n', 'eth_vault imports')
             + grab(vt, r'^pub type Address = \[u8; 20\];\n', 'Address') + grab(vt, r'^const HALF_ORDER: \[u8; 32\] = \[.*?^\];\n', 'HALF_ORDER')
             + ''.join(top_fn(vt, n) for n in ('low_s', 'keccak', 'scalar_of_secret', 'address_of_point', 'address_of_secret', 'sign', 'recover'))
             + (top_fn(vt, 'sign_fresh') if 'fn sign_fresh(' in vt else OLD_FRESH))
    imp_tx = grab(tt, r'^impl Tx1559 \{.*?^\}\n', 'impl Tx1559')
    if 'fn sign_fresh(' not in imp_tx:
        imp_tx = imp_tx[:imp_tx.rindex('}')] + OLD_TX_FRESH + '}\n'
    tx = (''.join(top_fn(tt, n) for n in ('rlp_uint', 'rlp_bytes', 'rlp_list', 'rlp_prefix', 'rlp_word'))
          + grab(tt, r'^#\[derive\(Clone, Debug, PartialEq, Eq\)\]\npub struct Tx1559 \{.*?^\}\n', 'Tx1559') + imp_tx + top_fn(tt, 'tx_hash'))
    vectors = ''.join(f'const VEC_{k}: &str = "{src(rev, NODE + "eth_vault/" + f).strip().lower() if k != "KEY" else src(rev, NODE + "eth_vault/" + f).strip()}";\n'
                      for k, f in VECTORS.items())
    z, s, e = reads(texts['zec'], texts['sol'], eth)
    sr = ''.join(f'    t.check("{n}", {str(v).lower()}, String::from("{w}: {v}"));\n' for n, v, w in (
        ('SR1', z, 'ZEC: slots only for its own proposals; its own payout and part move settle with settled and settled_own, its hand-over with settled_own, a found payment or part move with settled'),
        ('SR2', s, 'SOL: slots only from start_round; its own round settles with settled and settled_own, a found payment with settled'),
        ('SR3', e, 'ETH: payouts signed fresh, hand-overs plainly, both at the plain cap; its own payout sends settle with own_final and settled_own (no hand-over), found payments with settled')))
    return (PRELUDE.replace('//DECODE', grab(texts['obj'], r'^pub fn decode_exact<.*?^}\n', 'decode_exact'))
            .replace('//FLOOR', floor).replace('//VAULT', vault).replace('//TX', tx).replace('//VECTORS\n', vectors)
            .replace('//ETH', eth_part).replace('//SR\n', sr))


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
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', '-O', '-L', 'dependency=' + str(PIN), *externs, 'c.rs', '-o', 'c'], cwd=tmp, capture_output=True, text=True, timeout=120)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
            return 2
        r = subprocess.run(['./c'], cwd=tmp, capture_output=True, text=True, timeout=20)
        print(r.stdout, end='')
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t) * 1000)} ms (keystore, OS random source and the Ethereum '
          f'source SIMULATED; the curve, keccak and RFC 6979 the pinned archives\' own)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
