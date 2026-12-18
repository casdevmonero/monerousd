#!/usr/bin/env python3
"""A-F354 (lane claude-bridge, 2026-12-15; Codex REVIEW 3cab6247e369e550) — isolated proof that a coin lane's settlement floor stands
only on history the lane saw, with initial launch, a returning custodian and a gap after sync kept apart.

The defect at fecbad949. A coin lane books a burn only from the event of a block its node applied while the chain still owes it
(btc_payout absorb), and node_files::read_settle_floor read a lane with no record, no book and no mark as KNOWN at 0. A new custodian,
a node whose files were lost, and a node that adopted past blocks or took in a burn only after the chain had paid it never book that
burn. No floor covers its payment, so a source lagging below that payment shows the vault before the coins left while the burn is not
owed in the book: the solvency reading says "not short" for a vault that is short.

Why the fix is sound. `Class::ReleaseConfirm` takes a burn out of the chain's owed set only once its payout was final, so a burn a lane
never booked was paid before the lane learned of the miss. A transaction this node makes after that moment, final in its own source,
puts the source past that payment (v15, v16). INITIAL LAUNCH: while nothing of the coin was ever minted on this node's chain (its coin
ledger's and its USDm ledger's minted commitments are still the genesis zero under their own genesis blinds, which every mint and burn
re-blinds) no burn exists, the empty history is whole and the floor is known at 0, with no transaction and no fee.

A RESTART is whole only when the chain still matches what the lane kept: the fold of its coin's minted commitments in every vault,
written beside its book after each tick's burns were taken in. Every mint and burn re-blinds a minted commitment, so a burn applied,
saved by the node and never taken in before it stopped (the event queue starts empty in a new run) shows as a changed mark.

Extracted from the revision: node_files.rs RECORD_MARK, BOOK_MARK, WITNESS_MARK, SettleRecord, read_settle_floor, recovered_from_mark,
book_mark, write_settle_floor, Witness, witness_seed, restored_witness, kept_minted_mark, SettleFloor (struct and impl);
chain_object.rs decode_exact; peg.rs psm_genesis_blinds, reserve_short, vault_ledger, ledger_asset, ledger_vault,
ledger_asset_checked, is_vault_ledger, PegLedger's register_wrapped_asset, psm_commits, vault_ledger_genesis, asset_ledgers,
asset_never_minted, asset_minted_mark, release_pending and the coin, ledger and vault ids; bridge_assets.rs each row's coin and USDm
ledger; node.rs PayoutEvent, Node's coin_untouched, coin_minted_mark, payout_gaps, note_payout_gap; btc_payout.rs release_owed,
missed; unit_close_tx.rs piece_key.
SIMULATED: the keystore (plain files in a fresh folder), the OS random source, the solvency commitment and Poseidon's constant lanes
(a hash: what is proven is which commitment is compared, not the commitment), the custody ledger kinds (the five rows' ledgers), a
mint or burn (a new minted commitment), the node's adopt count, the source's balance at each height. A revision without v17 gets
stand-ins that do what its sites did: no watch, a witness settles as an own transaction, an own payout always counts, no burn is
ever seen missed, no coin is ever untouched.

Claims:
  U  a coin is untouched while neither its coin ledger nor its USDm ledger ever minted in any vault; a mint on either touches it, in
     vault 0 or a later vault, and Bitcoin's USDm ledger is the chain's top-level pair; an unknown row, or a ledger the chain never
     registered, is never untouched
  M  the minted mark changes at a mint or burn of the coin in any vault (Bitcoin's top-level pair included) and at nothing else: not
     another coin's mint, not a reserve that moved alone; two nodes holding the same chain fold the same mark
  L1 INITIAL LAUNCH: a lane with no files on an untouched coin is known at 0 and wants no witness (no fee)
  L2 the coin's first mint after the lane watched it untouched: still known at 0, durable after a save and a restart
  L3 a joiner whose node was still at genesis (untouched) when its lane opened, then caught up across a burn the chain had already
     paid: the burn is seen missed, the floor goes unknown, an own payout no longer lifts it, a witness made after the gap does,
     durably
  R1 A RETURNING CUSTODIAN: a lane with no files on a coin already used reads unknown and wants a witness; an own transaction of this
     run lifts it (v15 holds: nothing in this run came before the loss)
  R2 its files all lost (record, book and mark) on a used coin: unknown
  R3 a record lost beside its book is still recovered from the book's mark (v14 unchanged), and no gap means no change
  C1 A RESTART AFTER A BURN THE LANE NEVER TOOK IN (applied and saved, the node stopped before the next tick): unknown, wants a
     witness; an own transaction of the new run lifts it
  C2 a restart with nothing minted or burned since the lane's last tick keeps its known floor (no witness, no fee)
  C3 a lane from before the mark (a known record, no mark): unknown at its first watch
  C4 a mark that cannot be written: the run goes on known, and a restart after a later burn reads unknown; once it can be written,
     the next poll writes it though nothing new was minted, and a restart keeps the floor
  G1 AN ADOPT: a known floor goes unknown; on disk the record reads unknown and the book's mark is cleared, so a restart, and a
     record lost again, never recover the floor from before the adopt
  G6 (A-F363) a burn whose block this node abandoned (the index proves it absent) is never missed, whatever its kind; one the
     index cannot describe is still missed (held); a paid one is
  G2 a burn's event is missed exactly when worth something and no longer owed (a cash-out, a unit close with every piece paid);
     never while owed, at zero, or for a deposit; the gap count is the misses plus the adopts
  G3 after a gap an own payout does not count, the lane sends its witness without waiting on it; the witness lifts the floor and
     own payouts count again; a second gap drops it again
  G4 a witness sent before a gap is forgotten, in memory and beside the book (a restart does not restore it)
  G5 a gap while the coin is untouched changes nothing
  I1 INTERRUPTED STARTUP: a restart after a gap reads unknown; in the new run an own transaction lifts it, durably
  I2 a record that cannot be written at a gap: unknown in memory, and a restart reads unknown (the mark was cleared); no witness is
     sent and no new mark kept while it is unwritten (a restart could forget them); a witness lifts nothing until the known floor is
     on disk; once writable, the next watch writes it (a restart then reads unknown), a witness is wanted and lifts the floor
     durably
  RC THE RESULTING BOOK RECONCILES TO THE SAME CONFIRMED BALANCE: a custodian that missed a paid burn never reads "not short" while
     the vault is short at any source height; above its witness it reads exactly as a custodian that saw the burn and its payment
  W  the wiring: the runtime watches the three floors after the payout lane took in the tick's burns and before any coin lane
     ticks; each lane watches its own coin with the node's untouched, gap and minted-mark facts; each witness lifts through `witnessed` behind
     `own_payout_counts`, own payouts through `settled_own`; absorb notes a gap for each missed event before booking; the node's
     gap counter starts at 0
  (An empty witness account, named and held, is floor_member_witness.py's N1-N3, E6, S4 and Z4.)

Usage: floor_gap.py [WORK|<rev>] [sabotage: file:a=>>b|||...]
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
FILES = {'files': NODE + 'node_files.rs', 'obj': NODE + 'chain_object.rs', 'peg': NODE + 'peg.rs', 'assets': NODE + 'bridge_assets.rs',
         'node': NODE + 'node.rs', 'btc': NODE + 'btc_payout.rs', 'unit': NODE + 'unit_close_tx.rs', 'rt': NODE + 'node_runtime.rs',
         'persist': NODE + 'node/persist.rs', 'eth': NODE + 'eth_payout.rs', 'sol': NODE + 'sol_payout.rs', 'zec': NODE + 'zec_payout.rs'}
ARCHIVES = {k: fw.ARCHIVES[k] for k in ('postcard', 'serde', 'blake3')}

OLD_FLOOR = '''
    pub fn watch(&mut self, _book: &std::path::Path, _untouched: bool, _gaps: u64, _minted: [u8; 32]) {}
    pub fn witnessed(&mut self, position: u64, book: &std::path::Path) { self.settled_own(position, book) }
    pub fn own_payout_counts(&self) -> bool { true }
'''
OLD_NODE = '''
    pub fn coin_untouched(&self, _coin_ledger: u32) -> bool { false }
    pub fn payout_gaps(&self) -> u64 { 0 }
    pub fn note_payout_gap(&mut self) {}
    pub fn coin_minted_mark(&self, _coin_ledger: u32) -> [u8; 32] { [0; 32] }
'''
OLD_PEG = '''
    pub fn asset_never_minted(&self, _asset_id: u32) -> bool { false }
'''
OLD_MARK = '''
    pub fn asset_minted_mark(&self, _asset_id: u32, _h: &mut blake3::Hasher) {}
'''
OLD_BTC = '''
    pub(crate) fn missed(_node: &Node, _ev: &PayoutEvent) -> bool { false }
'''

PRELUDE = r'''#![allow(dead_code, unused_imports, unused_variables, unused_mut, unused_parens, clippy::all)]
use std::collections::{BTreeMap, BTreeSet, HashSet};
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
    /// SIMULATED: the OS random source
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
mod spend_frontier { pub type Digest4 = [u64; 4]; }
mod peg_attest { #[derive(Clone, Debug, PartialEq, Eq)] pub struct SweepAuth; }
mod usdm_decider {
    fn h(tag: &str, words: &[u64]) -> [u64; 4] {
        let mut x = blake3::Hasher::new_derive_key(tag);
        for w in words { x.update(&w.to_le_bytes()); }
        let b = x.finalize();
        let b = b.as_bytes();
        core::array::from_fn(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()))
    }
    pub mod confidential_solvency {
        pub fn u256_from_u64(v: u64) -> [u64; 4] { [v, 0, 0, 0] }
        /// SIMULATED: a hash of the value and the blind
        pub fn solvency_commit_256(v: [u64; 4], blind: [u64; 4]) -> [u64; 4] { super::h("sim solvency commit", &[v, blind].concat()) }
    }
    pub mod poseidon2_compress {
        /// SIMULATED: Poseidon's constant lanes (a hash of the two words)
        pub fn lanes_of_const(w: &[u64; 2]) -> [u64; 4] { super::h("sim lanes of const", w) }
    }
}
mod unit_close_tx {
//UNIT
}
mod peg {
    use crate::usdm_decider;
    use std::collections::{BTreeMap, HashSet};
//PEGCONST
    pub const GENESIS_PEG_RESERVE_BLIND: crate::spend_frontier::Digest4 = [11, 0, 0, 0];
    pub const GENESIS_PEG_MINTED_BLIND: crate::spend_frontier::Digest4 = [12, 0, 0, 0];
    pub struct WrappedAsset { pub reserve_commit: [u64; 4], pub minted_commit: [u64; 4], pub ratio_bps: u32, pub reserve_hwm_commit: [u64; 4] }
    #[derive(Default)]
    pub struct PegLedger {
        pub reserve_commit: [u64; 4], pub minted_commit: [u64; 4], pub reserve_hwm_commit: [u64; 4],
        pub wrapped_assets: BTreeMap<u32, WrappedAsset>, pub spent_burns: HashSet<[u8; 32]>, pub released: HashSet<[u8; 32]>,
    }
//PEGFNS
    impl PegLedger {
//PEGIMPL
    }
}
mod bridge_assets {
    pub struct Row { pub coin_ledger: u32, pub psm_ledger: Option<u32> }
//COINS
}
mod node {
//EVENT
    pub struct Node { pub peg: crate::peg::PegLedger, pub payout_gaps: u64, pub dsync_adopts: u64,
                      pub abandoned: std::collections::BTreeSet<[u8; 32]>, pub undescribed: std::collections::BTreeSet<[u8; 32]> }
    impl Node {
        pub fn peg(&self) -> &crate::peg::PegLedger { &self.peg }
        /// SIMULATED (A-F363, read by `missed` where it does): the chain index's answer for a burn's tag; `Some(false)` only for a
        /// burn whose block was abandoned, `None` where the index cannot describe it, else spent for good (a paid burn)
        pub fn burn_on_chain(&self, tag: &[u8; 32]) -> Option<bool> {
            if self.abandoned.contains(tag) { Some(false) } else if self.undescribed.contains(tag) { None } else { Some(true) }
        }
//NODE
    }
}
mod btc {
    use crate::node::{Node, PayoutEvent};
    pub struct PayoutLane;
    impl PayoutLane {
//BTC
    }
}

use node::{Node, PayoutEvent};
use node_files::{SettleFloor, Witness};
use btc::PayoutLane;

struct T { failed: u32 }
impl T {
    fn check(&mut self, name: &str, ok: bool, what: String) {
        println!("{} {name}: {what}", if ok { "PASS" } else { "FAIL" });
        if !ok { self.failed += 1; }
    }
}

fn chain() -> Node {
    use usdm_decider::confidential_solvency as cs;
    let mut p = peg::PegLedger::default();
    p.reserve_commit = cs::solvency_commit_256(cs::u256_from_u64(0), peg::GENESIS_PEG_RESERVE_BLIND);
    p.minted_commit = cs::solvency_commit_256(cs::u256_from_u64(0), peg::GENESIS_PEG_MINTED_BLIND);
    p.reserve_hwm_commit = p.reserve_commit;
    // as the chain is born: every bridge ledger but Bitcoin's (its pair is the top-level one, `PegLedger::genesis`), and the coin
    // ledgers a chain with founding seats holds from its first block (`node/persist.rs`)
    for r in bridge_assets::COINS {
        p.register_wrapped_asset(r.coin_ledger, 15_000);
        if let Some(id) = r.psm_ledger.filter(|id| *id != peg::NATIVE_PEG_ASSET_ID) { p.register_wrapped_asset(id, 15_000); }
    }
    Node { peg: p, payout_gaps: 0, dsync_adopts: 0, abandoned: Default::default(), undescribed: Default::default() }
}
/// SIMULATED: a mint (`turn` 9) or a burn (any other) on ledger `id`: its minted commitment under a new blind; a vault's ledger is
/// born at its genesis pair the first time something moves it, as the chain does
fn moved(n: &mut Node, id: u32, turn: u64) {
    let c = usdm_decider::confidential_solvency::solvency_commit_256([500, 0, 0, 0], [turn, 9, 9, u64::from(id)]);
    if id == peg::NATIVE_PEG_ASSET_ID {
        n.peg.minted_commit = c;
        return;
    }
    if !n.peg.wrapped_assets.contains_key(&id) {
        let born = peg::PegLedger::vault_ledger_genesis(id).unwrap();
        n.peg.wrapped_assets.insert(id, born);
    }
    n.peg.wrapped_assets.get_mut(&id).unwrap().minted_commit = c;
}
fn mint(n: &mut Node, id: u32) { moved(n, id, 9); }
fn burn(n: &mut Node, id: u32) { moved(n, id, 7); }
fn save(f: &SettleFloor, b: &Path) -> bool { f.write_before_book(b) && f.write_book(b, b"the book").is_ok() }
fn watch(f: &mut SettleFloor, b: &Path, n: &Node, coin: u32) { f.watch(b, n.coin_untouched(coin), n.payout_gaps(), n.coin_minted_mark(coin)); }
fn ob(nf: [u8; 32], release: u64) -> PayoutEvent {
    PayoutEvent::Obligation { usdm_nullifier: nf, release_sats: release, redeem_to: String::from("0xabc"), burn_height: 10, pay_after: 0 }
}
fn ticket(nf: [u8; 32], pieces: Vec<u64>) -> PayoutEvent {
    PayoutEvent::Ticket { usdm_nullifier: nf, release_sats: 100, burn_height: 10, pay_after: 0, ticket: vec![], epoch_ct: vec![], redeem_commit: [0; 32], pieces, proof: vec![] }
}

fn main() {
    let mut t = T { failed: 0 };
    let dir = std::env::temp_dir().join(format!("floor-gap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let book = |name: &str| dir.join(format!("{name}.bin"));
    let coin = peg::COIN_ETH_ASSET_ID;
    let psm = bridge_assets::COINS.iter().find(|r| r.coin_ledger == coin).and_then(|r| r.psm_ledger).unwrap();

    // U
    let g = chain();
    let (mut a, mut b) = (chain(), chain());
    mint(&mut a, psm);
    mint(&mut b, coin);
    let mut unregistered = chain();
    unregistered.peg.wrapped_assets.remove(&psm);
    let mut vault3 = chain();
    mint(&mut vault3, peg::vault_ledger(3, coin));
    let mut btc = chain();
    mint(&mut btc, peg::NATIVE_PEG_ASSET_ID);
    let u = [g.coin_untouched(coin), a.coin_untouched(coin), b.coin_untouched(coin), g.coin_untouched(99), a.coin_untouched(peg::COIN_SOL_ASSET_ID),
             unregistered.coin_untouched(coin), vault3.coin_untouched(coin), g.coin_untouched(peg::COIN_BTC_ASSET_ID), btc.coin_untouched(peg::COIN_BTC_ASSET_ID)];
    t.check("U", u == [true, false, false, false, true, false, false, true, false],
        format!("untouched at genesis, after a USDm-ledger mint, after a coin-ledger mint, an unknown row, another coin, a ledger never registered, a mint in vault 3, Bitcoin at genesis, after a mint on its top-level pair: {u:?}"));

    let mark = |n: &Node| n.coin_minted_mark(coin);
    let base = mark(&g);
    let mut burned = chain();
    mint(&mut burned, coin);
    let before_burn = mark(&burned);
    burn(&mut burned, coin);
    let mut other = chain();
    mint(&mut other, peg::COIN_SOL_ASSET_ID);
    let mut reserve_only = chain();
    reserve_only.peg.wrapped_assets.get_mut(&coin).unwrap().reserve_commit = [1, 2, 3, 4];
    let mut v3psm = chain();
    mint(&mut v3psm, peg::vault_ledger(3, psm));
    let btc_mark = (g.coin_minted_mark(peg::COIN_BTC_ASSET_ID), btc.coin_minted_mark(peg::COIN_BTC_ASSET_ID));
    let m = [mark(&a) != base, mark(&b) != base, mark(&burned) != before_burn, mark(&vault3) != base, mark(&v3psm) != base, btc_mark.0 != btc_mark.1,
             mark(&other) == base, mark(&reserve_only) == base, mark(&chain()) == base];
    t.check("M", m.iter().all(|x| *x),
        format!("changed by a USDm-ledger mint, a coin-ledger mint, a burn, a vault-3 coin mint, a vault-3 USDm mint, Bitcoin's top-level mint; unchanged by another coin, a reserve alone, another node on the same chain: {m:?}"));

    // L1, L2
    let mut n = chain();
    let b1 = book("launch");
    let mut f = SettleFloor::open(&b1);
    watch(&mut f, &b1, &n, coin);
    let l1 = (f.reading(), f.wants_witness());
    t.check("L1", l1 == (Some(0), false), format!("a lane with no files on an untouched coin: floor {:?}, wants a witness {}", l1.0, l1.1));
    mint(&mut n, psm);
    watch(&mut f, &b1, &n, coin);
    let saved = save(&f, &b1);
    let mut f2 = SettleFloor::open(&b1);
    watch(&mut f2, &b1, &n, coin);
    t.check("L2", f.reading() == Some(0) && !f.wants_witness() && saved && f2.reading() == Some(0),
        format!("its first mint after it watched: floor {:?}; saved {saved}, after a restart {:?}", f.reading(), f2.reading()));

    // L3
    let mut n3 = chain();
    let b3 = book("joiner");
    let mut f3 = SettleFloor::open(&b3);
    watch(&mut f3, &b3, &n3, coin);
    let at_genesis = f3.reading();
    mint(&mut n3, coin);
    let paid = [3u8; 32];
    let seen = PayoutLane::missed(&n3, &ob(paid, 100));
    if seen { n3.note_payout_gap(); }
    watch(&mut f3, &b3, &n3, coin);
    let (gone, wants) = (f3.reading(), f3.wants_witness());
    f3.settled_own(140, &b3);
    let own = f3.reading();
    f3.witnessed(150, &b3);
    let reopened = SettleFloor::open(&b3).reading();
    t.check("L3", at_genesis == Some(0) && seen && gone.is_none() && wants && own.is_none() && f3.reading() == Some(150) && reopened == Some(150),
        format!("opened at genesis {at_genesis:?}; a burn already paid seen missed {seen}: {gone:?}, wants a witness {wants}; an own payout {own:?}; the witness at 150 {:?}, after a restart {reopened:?}", f3.reading()));

    // R1, R2, R3
    let used_chain = || { let mut n = chain(); mint(&mut n, coin); n };
    let used = used_chain();
    let b4 = book("returning");
    let mut f4 = SettleFloor::open(&b4);
    watch(&mut f4, &b4, &used, coin);
    let (r1, w1) = (f4.reading(), f4.wants_witness());
    f4.settled_own(200, &b4);
    t.check("R1", r1.is_none() && w1 && f4.reading() == Some(200),
        format!("a lane with no files on a used coin: {r1:?}, wants a witness {w1}; an own transaction of this run at 200: {:?}", f4.reading()));
    // a lane as a node makes one: known at 0 at launch, then the coin's first mint taken in (its mark kept), a payout found at 50
    let kept = |name: &str| -> PathBuf {
        let p = book(name);
        let mut n = chain();
        let mut f = SettleFloor::open(&p);
        watch(&mut f, &p, &n, coin);
        mint(&mut n, coin);
        watch(&mut f, &p, &n, coin);
        f.settled(50);
        assert!(save(&f, &p) && f.reading() == Some(50));
        p
    };
    let b5 = kept("lost-all");
    for e in ["floor", "mark"] { std::fs::remove_file(b5.with_extension(e)).unwrap(); }
    std::fs::remove_file(&b5).unwrap();
    let mut f5 = SettleFloor::open(&b5);
    watch(&mut f5, &b5, &used, coin);
    t.check("R2", f5.reading().is_none(), format!("its record, book and mark all lost, the coin used: {:?}", f5.reading()));
    let b6 = kept("lost-record");
    std::fs::remove_file(b6.with_extension("floor")).unwrap();
    let mut f6 = SettleFloor::open(&b6);
    watch(&mut f6, &b6, &used, coin);
    t.check("R3", f6.reading() == Some(50), format!("its record lost beside its book: recovered from the mark at {:?}", f6.reading()));

    let c1 = kept("crash");
    let mut nc = used_chain();
    let mut fc = SettleFloor::open(&c1);
    watch(&mut fc, &c1, &nc, coin);
    let running = fc.reading();
    burn(&mut nc, coin);
    let mut fc2 = SettleFloor::open(&c1);
    watch(&mut fc2, &c1, &nc, coin);
    let (after, wants) = (fc2.reading(), fc2.wants_witness());
    fc2.settled_own(600, &c1);
    t.check("C1", running == Some(50) && after.is_none() && wants && fc2.reading() == Some(600) && SettleFloor::open(&c1).reading() == Some(600),
        format!("known at {running:?}, a burn applied and saved, the node stopped before its next tick: after the restart {after:?}, wants a witness {wants}; an own transaction of the new run at 600: {:?}", fc2.reading()));

    let c2 = kept("clean");
    let nc2 = used_chain();
    let mut fd = SettleFloor::open(&c2);
    watch(&mut fd, &c2, &nc2, coin);
    let saved = save(&fd, &c2);
    let mut fd2 = SettleFloor::open(&c2);
    watch(&mut fd2, &c2, &nc2, coin);
    t.check("C2", saved && fd2.reading() == Some(50) && !fd2.wants_witness(), format!("a restart with nothing minted or burned since the last tick: {:?}, wants a witness {}", fd2.reading(), fd2.wants_witness()));

    let c3 = kept("before-mark");
    let _ = std::fs::remove_file(c3.with_extension("minted"));
    let mut fe = SettleFloor::open(&c3);
    let on_disk = fe.reading();
    watch(&mut fe, &c3, &used_chain(), coin);
    t.check("C3", on_disk == Some(50) && fe.reading().is_none(), format!("a lane from before the mark, its record known at {on_disk:?}: at its first watch {:?}", fe.reading()));

    let c4 = kept("jammed-mark");
    let mut nf = used_chain();
    let mut ff = SettleFloor::open(&c4);
    watch(&mut ff, &c4, &nf, coin);
    let _ = std::fs::remove_file(c4.with_extension("minted"));
    std::fs::create_dir_all(c4.with_extension("minted")).unwrap();
    burn(&mut nf, coin);
    watch(&mut ff, &c4, &nf, coin);
    let running = ff.reading();
    let mut ff2 = SettleFloor::open(&c4);
    watch(&mut ff2, &c4, &nf, coin);
    let restarted = ff2.reading();
    // another lane, the same history, no restart: its mark writable again before it stops
    let c4b = kept("jammed-mark-again");
    let mut ng = used_chain();
    let mut fg = SettleFloor::open(&c4b);
    watch(&mut fg, &c4b, &ng, coin);
    let _ = std::fs::remove_file(c4b.with_extension("minted"));
    std::fs::create_dir_all(c4b.with_extension("minted")).unwrap();
    burn(&mut ng, coin);
    watch(&mut fg, &c4b, &ng, coin);
    std::fs::remove_dir_all(c4b.with_extension("minted")).unwrap();
    watch(&mut fg, &c4b, &ng, coin);
    let mut ff3 = SettleFloor::open(&c4b);
    watch(&mut ff3, &c4b, &ng, coin);
    t.check("C4", running == Some(50) && restarted.is_none() && ff3.reading() == Some(50),
        format!("its mark unwritable, a burn taken in: the run stays at {running:?}; a restart {restarted:?}; the mark writable again, the next poll writes it with nothing new minted, and a restart then {:?}", ff3.reading()));

    // G1, I1
    let b7 = kept("adopt");
    let mut n7 = used_chain();
    let mut f7 = SettleFloor::open(&b7);
    watch(&mut f7, &b7, &n7, coin);
    let before = f7.reading();
    n7.dsync_adopts += 1;
    watch(&mut f7, &b7, &n7, coin);
    let after = f7.reading();
    let restarted = SettleFloor::open(&b7).reading();
    let disk = std::fs::read(b7.with_extension("floor")).unwrap();
    std::fs::remove_file(b7.with_extension("floor")).unwrap();
    let lost_again = SettleFloor::open(&b7).reading();
    t.check("G1", before == Some(50) && after.is_none() && restarted.is_none() && lost_again.is_none(),
        format!("known at {before:?}, an adopt: {after:?}; a restart {restarted:?}; the record lost again {lost_again:?} (the mark cleared)"));
    std::fs::write(b7.with_extension("floor"), &disk).unwrap();
    let n7b = used_chain();
    let mut f7b = SettleFloor::open(&b7);
    watch(&mut f7b, &b7, &n7b, coin);
    let held = f7b.reading();
    f7b.settled_own(300, &b7);
    t.check("I1", held.is_none() && f7b.reading() == Some(300) && SettleFloor::open(&b7).reading() == Some(300),
        format!("a restart after the gap: {held:?}; an own transaction of the new run at 300: {:?}, after another restart {:?}", f7b.reading(), SettleFloor::open(&b7).reading()));

    // G2
    let mut n8 = chain();
    let (owed, gone, unit) = ([1u8; 32], [2u8; 32], [4u8; 32]);
    n8.peg.spent_burns.insert(owed);
    let piece1 = unit_close_tx::piece_key(&unit, 1);
    n8.peg.spent_burns.insert(piece1);
    let open_close = PayoutLane::missed(&n8, &ticket(unit, vec![60, 40]));
    n8.peg.spent_burns.remove(&piece1);
    let paid_close = PayoutLane::missed(&n8, &ticket(unit, vec![60, 40]));
    let deposit = PayoutEvent::ReserveCoin { address: String::from("bc1q"), d_blind: [0; 4], sweep: None };
    let m = [PayoutLane::missed(&n8, &ob(owed, 100)), PayoutLane::missed(&n8, &ob(gone, 100)), PayoutLane::missed(&n8, &ob(gone, 0)),
             PayoutLane::missed(&n8, &ticket(owed, vec![])), PayoutLane::missed(&n8, &ticket(gone, vec![])), open_close, paid_close, PayoutLane::missed(&n8, &deposit)];
    n8.note_payout_gap();
    n8.note_payout_gap();
    n8.dsync_adopts = 3;
    t.check("G2", m == [false, true, false, false, true, false, true, false] && n8.payout_gaps() == 5,
        format!("missed: owed {}, paid {}, zero {}, a ticket owed {}, paid {}, a unit close with a piece owed {}, every piece paid {}, a deposit {}; two misses and three adopts count {}",
            m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], n8.payout_gaps()));

    // G6 (A-F363): a burn whose block this node abandoned was never paid (payment waits for finality): no miss
    let mut n9 = chain();
    let (lost, dark, lost_close) = ([5u8; 32], [6u8; 32], [7u8; 32]);
    n9.abandoned.insert(lost);
    n9.abandoned.insert(lost_close);
    n9.undescribed.insert(dark);
    let g6 = [PayoutLane::missed(&n9, &ob(lost, 100)), PayoutLane::missed(&n9, &ticket(lost, vec![])), PayoutLane::missed(&n9, &ticket(lost_close, vec![60, 40])),
              PayoutLane::missed(&n9, &ob(dark, 100)), PayoutLane::missed(&n9, &ob(gone, 100)), PayoutLane::missed(&n9, &ticket(gone, vec![]))];
    t.check("G6", g6 == [false, false, false, true, true, true],
        format!("abandoned: a cash-out missed {}, a ticket {}, a unit close {}; the index cannot describe it: missed {} (held); paid: a cash-out {}, a ticket {}",
            g6[0], g6[1], g6[2], g6[3], g6[4], g6[5]));

    // G3
    let b9 = kept("again");
    let mut n9 = used_chain();
    let mut f9 = SettleFloor::open(&b9);
    watch(&mut f9, &b9, &n9, coin);
    n9.note_payout_gap();
    watch(&mut f9, &b9, &n9, coin);
    let counts = f9.own_payout_counts();
    f9.settled_own(400, &b9);
    let own = f9.reading();
    f9.witnessed(410, &b9);
    let lifted = (f9.reading(), f9.own_payout_counts());
    n9.dsync_adopts += 1;
    watch(&mut f9, &b9, &n9, coin);
    t.check("G3", !counts && own.is_none() && lifted == (Some(410), true) && f9.reading().is_none(),
        format!("after a gap an own payout counts {counts}: {own:?}; the witness at 410: {:?}, own payouts count {}; a second gap: {:?}", lifted.0, lifted.1, f9.reading()));

    // G4
    let b10 = book("witness-before");
    let mut f10 = SettleFloor::open(&b10);
    let mut n10 = chain();
    mint(&mut n10, coin);
    watch(&mut f10, &b10, &n10, coin);
    let sent = f10.witness_sent(Witness { id: String::from("w1"), lapse: [1; 32] }, &b10);
    let in_flight = f10.witness_in_flight().is_some();
    let kept_before = SettleFloor::open(&b10).witness_in_flight().is_some();
    n10.note_payout_gap();
    watch(&mut f10, &b10, &n10, coin);
    let mem = f10.witness_in_flight().is_some();
    let disk = SettleFloor::open(&b10).witness_in_flight().is_some();
    t.check("G4", sent && in_flight && kept_before && !mem && !disk,
        format!("a witness sent ({sent}) and kept ({kept_before}), then a gap: still outstanding in memory {mem}, after a restart {disk}"));

    // G5
    let mut n11 = chain();
    let b11 = book("untouched-gap");
    let mut f11 = SettleFloor::open(&b11);
    watch(&mut f11, &b11, &n11, coin);
    n11.note_payout_gap();
    n11.dsync_adopts += 1;
    watch(&mut f11, &b11, &n11, coin);
    t.check("G5", f11.reading() == Some(0), format!("a gap and an adopt while the coin is untouched: {:?}", f11.reading()));

    // I2
    let b12 = kept("jammed");
    let mut n12 = used_chain();
    let mut f12 = SettleFloor::open(&b12);
    watch(&mut f12, &b12, &n12, coin);
    std::fs::remove_file(b12.with_extension("floor")).unwrap();
    std::fs::create_dir_all(b12.with_extension("floor")).unwrap();
    n12.note_payout_gap();
    watch(&mut f12, &b12, &n12, coin);
    let restarted = SettleFloor::open(&b12).reading();
    let gapped = f12.reading();
    let held = f12.wants_witness();
    let mark_before = std::fs::read(b12.with_extension("minted")).unwrap_or_default();
    burn(&mut n12, coin);
    watch(&mut f12, &b12, &n12, coin);
    let mark_kept = !mark_before.is_empty() && std::fs::read(b12.with_extension("minted")).unwrap_or_default() == mark_before;
    f12.witnessed(500, &b12);
    let unwritten = (f12.reading(), SettleFloor::open(&b12).reading());
    std::fs::remove_dir_all(b12.with_extension("floor")).unwrap();
    watch(&mut f12, &b12, &n12, coin);
    let written = SettleFloor::open(&b12).reading();
    let wanted = f12.wants_witness();
    let mark_moved = std::fs::read(b12.with_extension("minted")).unwrap_or_default() == n12.coin_minted_mark(coin);
    f12.witnessed(510, &b12);
    t.check("I2", gapped.is_none() && restarted.is_none() && !held && mark_kept && unwritten == (None, None) && written.is_none() && wanted && mark_moved
            && f12.reading() == Some(510) && SettleFloor::open(&b12).reading() == Some(510),
        format!("a gap with an unwritable record: {gapped:?} in memory, {restarted:?} after a restart, wants a witness {held}, the mark kept from before {mark_kept}; a witness while still unwritable {unwritten:?}; once writable: a restart {written:?}, wants a witness {wanted}, the mark moved {mark_moved}, the witness at 510 {:?}, after a restart {:?}", f12.reading(), SettleFloor::open(&b12).reading()));

    // RC
    let (reserve, leg, paid_at) = (950u128, 100u128, 120u64);
    let held = |s: u64| if s >= paid_at { 1000 - leg } else { 1000 };
    let truly_short = |s: u64| held(s) < reserve + if s < paid_at { leg } else { 0 };
    let verdict = |floor: Option<u64>, s: u64| floor.and_then(|f| (s >= f).then(|| peg::reserve_short(reserve, held(s), 0)));
    let saw = { let p = book("saw"); let mut f = SettleFloor::open(&p); watch(&mut f, &p, &chain(), coin); f.settled(paid_at); f.reading() };
    let b13 = book("missed");
    let mut f13 = SettleFloor::open(&b13);
    watch(&mut f13, &b13, &used, coin);
    let before_witness: Vec<(u64, Option<bool>)> = [90, 100, 119, 125].iter().map(|s| (*s, verdict(f13.reading(), *s))).collect();
    f13.witnessed(130, &b13);
    let after: Vec<(u64, Option<bool>, Option<bool>)> = [100, 125, 130, 140, 160].iter().map(|s| (*s, verdict(f13.reading(), *s), verdict(saw, *s))).collect();
    let never_clear = (80..200).all(|s| !(truly_short(s) && verdict(f13.reading(), s) == Some(false))) && before_witness.iter().all(|(s, v)| !(truly_short(*s) && *v == Some(false)));
    let same = after.iter().filter(|(s, ..)| *s >= 130).all(|(s, v, a)| v == a && *v == Some(truly_short(*s)));
    t.check("RC", never_clear && same,
        format!("missed a burn paid at {paid_at} (truly short at every height): before its witness {before_witness:?}; after (height, it, a custodian that saw the payment) {after:?}"));
//W
    println!("{} failed", t.failed);
    let _ = std::fs::remove_dir_all(&dir);
    std::process::exit(if t.failed == 0 { 0 } else { 1 });
}
'''


def method_any(text, name):
    return fw.grab(text, r'^    (?:pub(?:\(crate\))? )?fn ' + re.escape(name) + r'\(.*?^    }\n', name)


def body_of(text, name):
    return method_any(text, name)


def wiring(t):
    rt, btc, persist = t['rt'], t['btc'], t['persist']
    tick = body_of(rt, 'payout_lane_tick')
    order = [tick.find(x) for x in ('self.payout_lane_out(now_ms)', 'self.foreign_handoff_tick();', 'self.coin_floors_watch();', 'self.coin_lanes_tick(')]
    w1 = -1 not in order and order == sorted(order)
    floors = fw.optional(body_of, rt, 'coin_floors_watch')
    w1 = w1 and all(f'self.{l}_payout.watch_floor(&self.node);' in floors for l in ('eth', 'sol', 'zec'))
    w2, w3 = True, True
    for lane, coin, path in (('eth', 'COIN_ETH_ASSET_ID', '&self.book_path'), ('sol', 'COIN_SOL_ASSET_ID', '&book_path()'), ('zec', 'COIN_ZEC_ASSET_ID', '&book_path()')):
        text = t[lane]
        wf = fw.optional(body_of, text, 'watch_floor')
        w2 = w2 and f'let coin = crate::peg::{coin};' in wf and f'self.floor.watch({path}, node.coin_untouched(coin), node.payout_gaps(), node.coin_minted_mark(coin));' in wf
        wit = fw.optional(body_of, text, 'witness')
        w3 = (w3 and 'self.floor.witnessed(' in wit and 'self.floor.settled_own(' not in wit
              and 'if !self.floor.wants_witness() || (self.floor.own_payout_counts() && self.slots.values().any(|s| s.sent.is_some())) {' in wit
              and 'self.floor.settled_own(' in text.replace(wit, ''))
    ab = fw.optional(body_of, btc, 'absorb')
    gate = 'for ev in node.drain_payout_events() {\n            // ⭐ A-F354: a burn already paid when it reached this lane is a gap in every coin lane\'s history\n            if Self::missed(node, &ev) {\n                node.note_payout_gap();\n            }\n            match ev {'
    w4 = gate in ab
    w5 = 'payout_gaps: 0,' in persist
    return [('W1', w1, 'the runtime watches the three floors after the payout lane took in the tick and before any coin lane ticks'),
            ('W2', w2, 'each lane watches its own coin with the node\'s untouched, gap and minted-mark facts'),
            ('W3', w3, 'each witness lifts through witnessed behind own_payout_counts, own payouts through settled_own'),
            ('W4', w4, 'absorb notes a gap for each missed event before it books anything'),
            ('W5', w5, 'the node\'s gap counter starts at 0 in a run')]


def build(rev, sabotage=''):
    t = {k: fw.src(rev, v) for k, v in FILES.items()}
    for part in filter(None, sabotage.split('|||')):
        k, rest = part.split(':', 1)
        a, b = rest.split('=>>', 1)
        a, b = a.replace('\\n', '\n'), b.replace('\\n', '\n')
        if a not in t[k]:
            raise SystemExit(f'sabotage text not found in {k}: {a!r}')
        t[k] = t[k].replace(a, b, 1)
    nfs, peg, node, btc = t['files'], t['peg'], t['node'], t['btc']
    floor = (fw.grab(nfs, r'^pub const RECORD_MARK: u8 = .*?;\n', 'RECORD_MARK') + fw.grab(nfs, r'^pub const BOOK_MARK: u8 = .*?;\n', 'BOOK_MARK')
             + fw.grab(nfs, r'^pub const WITNESS_MARK: u8 = .*?;\n', 'WITNESS_MARK')
             + ''.join(fw.top_fn(nfs, n) for n in ('read_settle_floor', 'book_mark', 'recovered_from_mark', 'write_settle_floor', 'witness_seed', 'restored_witness'))
             + fw.optional(fw.top_fn, nfs, 'kept_minted_mark')
             + fw.grab(nfs, r'^#\[derive\([^\n]*serde::Serialize[^\n]*\)\]\npub struct SettleRecord \{.*?^\}\n', 'SettleRecord')
             + fw.grab(nfs, r'^#\[derive\(Debug, Default\)\]\npub struct SettleFloor \{.*?^\}\n', 'SettleFloor')
             + fw.grab(nfs, r'^#\[derive\(Debug, Clone, PartialEq, Eq\)\]\npub struct Witness \{.*?^\}\n', 'Witness'))
    imp = fw.grab(nfs, r'^impl SettleFloor \{.*?^\}\n', 'impl SettleFloor')
    if 'fn watch(' not in imp:
        imp = imp[:imp.rindex('}')] + OLD_FLOOR + '}\n'
    floor += imp
    ids = ('NATIVE_PEG_ASSET_ID', 'XMR_PEG_ASSET_ID', 'ETH_PEG_ASSET_ID', 'SOL_PEG_ASSET_ID', 'ZEC_PEG_ASSET_ID', 'COIN_BTC_ASSET_ID',
           'COIN_XMR_ASSET_ID', 'COIN_ETH_ASSET_ID', 'COIN_SOL_ASSET_ID', 'COIN_ZEC_ASSET_ID', 'VAULT_LEDGER_BIT', 'CUSTODIAN_SLOT_BITS', 'VAULT_INDEX_MAX')
    pegconst = ''.join(fw.grab(peg, r'^pub const ' + i + r': u32 = .*?;\n', i) for i in ids)
    rows = re.findall(r'psm_ledger: (None|Some\(crate::peg::(\w+)\)),\s*coin_ledger: crate::peg::(\w+),', t['assets'])
    if len(rows) != 5:
        raise SystemExit(f'expected five coin rows, read {len(rows)}')
    # SIMULATED: the custody ledger kinds are the five rows' ledgers (the real list derives every bridge slot and coin ledger)
    pegconst += 'pub const CUSTODY_LEDGER_KINDS: &[u32] = &[' + ', '.join(sorted({c for *_, c in rows} | {q for p, q, c in rows if p != 'None'})) + '];\n'
    pegfns = ''.join(fw.top_fn(peg, n) for n in ('psm_genesis_blinds', 'reserve_short', 'vault_ledger', 'ledger_asset', 'ledger_vault', 'ledger_asset_checked', 'is_vault_ledger'))
    pegimpl = (''.join(method_any(peg, n) for n in ('register_wrapped_asset', 'release_pending', 'psm_commits', 'vault_ledger_genesis'))
               + fw.optional(method_any, peg, 'asset_ledgers') + (fw.optional(method_any, peg, 'asset_never_minted') or OLD_PEG)
               + (fw.optional(method_any, peg, 'asset_minted_mark') or OLD_MARK))
    # the harness's own mint births a vault's ledger as psm_entry_mut does: it calls the real genesis from outside the impl
    pegimpl = pegimpl.replace('    fn vault_ledger_genesis(', '    pub fn vault_ledger_genesis(')
    coins = 'pub const COINS: &[Row] = &[' + ', '.join(
        f'Row {{ coin_ledger: crate::peg::{c}, psm_ledger: {"None" if p == "None" else "Some(crate::peg::" + q + ")"} }}' for p, q, c in rows) + '];\n'
    event = fw.grab(node, r'^#\[derive\(Clone, Debug, PartialEq, Eq\)\]\npub enum PayoutEvent \{.*?^\}\n', 'PayoutEvent')
    nodefns = (''.join(method_any(node, n) for n in ('coin_untouched', 'coin_minted_mark', 'payout_gaps', 'note_payout_gap'))
               if 'fn coin_untouched(' in node else OLD_NODE)
    btcfns = method_any(btc, 'release_owed') + (fw.optional(method_any, btc, 'missed') or OLD_BTC)
    w = ''.join(f'    t.check("{n}", {str(v).lower()}, String::from("{d}: {v}"));\n' for n, v, d in wiring(t))
    return (PRELUDE.replace('//DECODE', fw.grab(t['obj'], r'^pub fn decode_exact<.*?^}\n', 'decode_exact')).replace('//FLOOR', floor)
            .replace('//UNIT', fw.top_fn(t['unit'], 'piece_key')).replace('//PEGCONST', pegconst).replace('//PEGFNS', pegfns)
            .replace('//PEGIMPL', pegimpl).replace('//COINS', coins).replace('//EVENT', event).replace('//NODE', nodefns)
            .replace('//BTC', btcfns).replace('//W\n', w))


def run(rev='WORK', sabotage=''):
    t0 = time.monotonic()
    externs = []
    for name, (file, digest) in ARCHIVES.items():
        p = fw.PIN / file
        if hashlib.sha256(p.read_bytes()).hexdigest()[:16] != digest:
            print(f'the {name} archive is not the pinned one')
            return 2
        externs += ['--extern', f'{name}={p}']
    prog = build(rev, sabotage)
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'c.rs').write_text(prog)
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', '-O', '-L', 'dependency=' + str(fw.PIN), *externs, 'c.rs', '-o', 'c'],
                           cwd=tmp, capture_output=True, text=True, timeout=120)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
            return 2
        r = subprocess.run(['./c'], cwd=tmp, capture_output=True, text=True, timeout=20)
        print(r.stdout, end='')
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t0) * 1000)} ms (keystore, OS random source, the solvency '
          f'commitment, a mint, the adopt count and the source\'s balances SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
