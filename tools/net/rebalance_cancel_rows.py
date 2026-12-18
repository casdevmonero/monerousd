#!/usr/bin/env python3
"""A-F362 (lane claude-bridge, 2026-12-15) — isolated proof that a rebalance part's cancel holds two thirds of the key that signs its move.

Before: the cancel door counted two thirds of the giving vault's CURRENT SEATS by bond weight. A move is signed by the vault's key
row: Bitcoin, Ether, SOL and Zcash by two thirds of its slots, Monero by two thirds of its members. A-F360's "two thirds on each
side need a member on both" held only when both sides count one set in one measure. (1) Members who signed a move could leave and
newcomers who never saw it filled two thirds of the seats. (2) In bond weight alone, the six light members of nine sign a Monero
move (two thirds of the members) while the three heavy ones (0.30 of the bond each, under the twin rule's third) hold two thirds
of the weight and sign the cancel. Either way the move paid and the cancel gave the giving vault its part back.

After: `PegLedger::vault_part_row` names the key current at the carve. The cancel needs two thirds of it in slots AND members
(`peg::row_two_thirds`), whoever holds a seat; a move gets a fresh signature only while that key is still current
(`Node::rebalance_move_open`), Bitcoin's part move spends only its leaf's coins, and the key (with any key of the receiving vault
alive since the slot opened) is not retired while the slot is open (`PegLedger::vault_part_holds_row`), so its members stay bonded
(R4) and answer. A member seated elsewhere or nowhere co-signs the cancel two thirds of the seats signed
(`Node::rebalance_cancel_cosigns`); signer, book and framer rules follow (`rebalance_signer_allowed`, `rebalance_party`,
`rebalance_entry_met`).

Extracted from the revision, byte for byte: peg.rs `check_vault_cancel`, `check_vault_key_retire`, `threshold_ok`,
`tally_attestors`, and where they exist `vault_part_row`, `vault_part_holds_row`, `row_two_thirds`; psm.rs `impl BondQuorum for
VaultQuorum`; btc_tx.rs `SLOT_TARGET`, `custody_slots`; quorum_math.rs `two_thirds_met`; xmr_custody.rs `threshold`;
node/rebalance_lane.rs `rebalance_move_open`, `own_rebalance_sigs`, `rebalance_sig_msg`, `rebalance_signer_allowed`,
`rebalance_party`, `prune_rebalance_book`, `rebalance_sig_ingest`, `rebalance_entry_met`, and where they exist
`rebalance_cancel_seated`, `rebalance_part_row_names`, `rebalance_cancel_cosigns`; btc_payout.rs `verify_rebalance_move`'s input
checks up to its leaf lookup and `propose_rebalance_move`'s coin filter.
SIMULATED: ML-DSA (an id is blake3 of the key, a signature blake3 of a per-key secret and the message), the statements' digests and
messages, the door's `now + part = after` proofs (A-F362 does not touch them), the seats, a seated custodian's openings and posts,
the lanes' locks (`moved`), the carve, consent and take statements (none in these scenarios).

Claims (window 100 ticks, a part opened at tick 20, the cancel at 120):
  C1  six seats, four of them signed the move and left, four newcomers joined (a new key since 60): all six seats sign the
      cancel; their two thirds of the seats hold, the door refuses it (the carve's key has two of six)
  C2  the four who signed hold their locks and, seated nowhere, co-sign nothing
  C3  no move signed: the four who left co-sign exactly the seats' statement, the framer keeps them, its entry is met, the door takes it
  C4  the carve's key's two thirds is the line: the seats with two who left take it, with one they do not
  C5  Monero: nine seats, three heavy (300) and six light (17); the six light sign a Monero move (xmr threshold(9) = 6); the three
      heavy sign the cancel: two thirds of the weight and of the slots, refused on the members
  C6  slots: the three heavy sign a Bitcoin move (51 of 57 slots, k 38) and leave, three heavy newcomers join; the newcomers and
      the six light sign the cancel: the seats and six of nine members hold, refused on the slots
  C7  the move is open inside half the window only while the vault's key is the carve's; a take after the carve closes it, a take
      in the carve's block leaves it open
  C8  the carve's key, replaced and past its address window, is not retired while the slot is open; it is once the slot is gone
  C9  the receiving vault's key replaced after the slot opened is not retired while it is open; one replaced before it is
  C10 a cancel is signed and kept by a member of the carve's key seated nowhere; never by a stranger; a newcomer's seat still signs
  C11 the framer's entry for the cancel is not met by the seats alone, it is with the key's two thirds
  C12 the co-signature is on the seats' statement only (never a variant one seat signed), never before the window, never twice for a
      member seated in that vault, never for a vault whose key does not name it
  C13 row_two_thirds: four of six yes, three no, a forged member signature fails it closed, a repeat counts once, a stranger nothing;
      a row with no leaf counts its members equally
  C14 two_thirds_met of a count is Monero's threshold for 1..16 members
  C15 Bitcoin's verifier refuses a part input under an older key of the vault (and another vault's, and a deposit), takes the current key's
  C16 Bitcoin's proposer picks only the current key's coins

    python3 -I -B rebalance_cancel_rows.py <rev|WORK> ['old=>>new' sabotages, '|||' between]

Exit 1 on any failed claim.
"""
import hashlib
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import floor_witness as fw  # noqa: E402

NODE = 'monerousd-node-zkdag/src/'
FILES = {'peg': NODE + 'peg.rs', 'lane': NODE + 'node/rebalance_lane.rs', 'btc': NODE + 'btc_payout.rs', 'tx': NODE + 'btc_tx.rs',
         'qm': NODE + 'quorum_math.rs', 'xmr': NODE + 'xmr_custody.rs', 'psm': NODE + 'psm.rs'}

PRELUDE = r'''
#![allow(dead_code, unused_imports, unused_variables, unused_mut, unused_labels, unreachable_code)]
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

pub mod pqauth {
    /// SIMULATED ML-DSA: an id is blake3 of the key; a signature blake3(secret ‖ msg), the secret blake3("sk" ‖ key)
    pub fn pubkey_id(pk: &[u8]) -> [u8; 32] { *blake3::hash(pk).as_bytes() }
    pub fn secret_of(pk: &[u8]) -> Vec<u8> { let mut h = blake3::Hasher::new(); h.update(b"sk"); h.update(pk); h.finalize().as_bytes().to_vec() }
    pub fn ml_dsa_sign(msg: &[u8], sk: &[u8]) -> Option<Vec<u8>> { let mut h = blake3::Hasher::new(); h.update(sk); h.update(msg); Some(h.finalize().as_bytes().to_vec()) }
    pub trait PqVerifier { fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool; }
    pub struct MlDsaVerifier;
    impl PqVerifier for MlDsaVerifier {
        fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool { ml_dsa_sign(msg, &secret_of(pk)).is_some_and(|s| s == sig) }
    }
}
pub mod quorum_math {
//QM
}
pub mod btc_tx {
//SLOTS
}
pub mod xmr_custody {
//XMRT
}
pub mod psm {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct MintAttestor { pub pubkey: Vec<u8>, pub sig: Vec<u8> }
    pub trait BondQuorum {
        fn bond_of(&self, id: &[u8; 32]) -> u128;
        fn total_bond(&self) -> u128;
        fn vault_count(&self) -> u32 { 1 }
        fn vault(&self, _vault: u32) -> Option<(VaultQuorum, u128)> { None }
        fn has_vault(&self, vault: u32) -> bool { vault < self.vault_count() }
    }
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct VaultQuorum { pub members: Vec<([u8; 32], u128)> }
//VQ
}
pub mod peg {
    use crate::pqauth::{pubkey_id, PqVerifier};
    use crate::psm::{BondQuorum, MintAttestor, VaultQuorum};
    use std::collections::{BTreeMap, HashSet};
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PegOutcome { Replay, BadRequest, InsufficientThreshold, ConfidentialPublished, ConfidentialRedeemed, ConfidentialMinted }
    pub struct Tally { pub counted: Vec<(usize, u128)>, pub met: bool }
    pub type LedgerPair = ([u8; 4], [u8; 4]);
    pub type LedgerOpening = (u128, [u8; 4], u128, [u8; 4]);
    pub type RebalancePost = (u32, Option<LedgerPair>, LedgerPair);
    #[derive(Clone, Debug)]
    pub struct RebalanceLeg { pub asset: u32, pub part: Option<LedgerPair>, pub post: LedgerPair }
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PartLeg { pub asset: u32 }
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VaultPart { pub into: u32, pub opened_tick: u64, pub legs: Vec<PartLeg> }
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct VaultBtcKey { pub leaf: [u8; 32], pub members: Vec<([u8; 32], u128)> }
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct VaultKeyRow { pub members: Vec<[u8; 32]>, pub btc: VaultBtcKey, pub xmr_address: Vec<u8>, pub since_tick: u64, pub replaced_tick: Option<u64>, pub mixed_tick: u64 }
    /// SIMULATED chain: the slots and every vault's key rows
    #[derive(Clone, Default)]
    pub struct PegLedger { pub vault_parts: BTreeMap<u32, VaultPart>, pub keys: BTreeMap<u32, Vec<VaultKeyRow>> }
    impl PegLedger {
        pub fn vault_part(&self, from: u32) -> Option<&VaultPart> { self.vault_parts.get(&from) }
        pub fn vault_parts_all(&self) -> impl Iterator<Item = (u32, &VaultPart)> { self.vault_parts.iter().map(|(v, p)| (*v, p)) }
        pub fn vault_keys(&self, v: u32) -> &[VaultKeyRow] { self.keys.get(&v).map_or(&[], |k| k.as_slice()) }
        pub fn vault_key_current(&self, v: u32) -> Option<&VaultKeyRow> { self.vault_keys(v).iter().find(|k| k.replaced_tick.is_none()) }
        pub fn rebalance_posts(legs: &[RebalanceLeg]) -> Vec<RebalancePost> { legs.iter().map(|l| (l.asset, l.part, l.post)).collect() }
        /// SIMULATED messages: each names its statement and the slot it binds
        pub fn vault_cancel_msg(&self, from: u32, posts: &[RebalancePost]) -> Vec<u8> { format!("cancel {from} {posts:?} {:?}", self.vault_parts.get(&from)).into_bytes() }
        pub fn vault_carve_msg(&self, from: u32, into: u32, posts: &[RebalancePost]) -> Vec<u8> { format!("carve {from} {into} {posts:?}").into_bytes() }
        pub fn vault_take_msg(&self, from: u32, posts: &[RebalancePost]) -> Vec<u8> { format!("take {from} {posts:?} {:?}", self.vault_parts.get(&from)).into_bytes() }
        pub fn vault_part_consent_msg(&self, from: u32, since: u64) -> Vec<u8> { format!("consent {from} {since}").into_bytes() }
        pub fn vault_key_retire_msg(&self, vault: u32, since: u64) -> Vec<u8> { format!("retire {vault} {since}").into_bytes() }
        /// SIMULATED: the door's `now + part = after` proofs (A-F362 leaves them as they were)
        fn vault_part_added_holds(&self, _slot: &VaultPart, _vault: u32, _legs: &[RebalanceLeg]) -> bool { true }
//PEG_METHODS
    }
//PEG_FREE
}
use peg::{LedgerOpening, PartLeg, PegLedger, PegOutcome, RebalanceLeg, RebalancePost, VaultBtcKey, VaultKeyRow, VaultPart};
use psm::{BondQuorum, MintAttestor, VaultQuorum};
const HAS_ROWS: bool = //HAS_ROWS;
pub const MAX_SIGS: usize = 256;
pub const REBALANCE_RELAY_RING: usize = 1_024;
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RebalanceStatement {
    Carve { from: u32, into: u32, posts: Vec<RebalancePost> },
    Consent { from: u32, key_since_tick: u64 },
    Take { from: u32, posts: Vec<RebalancePost> },
    Cancel { from: u32, posts: Vec<RebalancePost> },
}
impl RebalanceStatement {
    pub fn from(&self) -> u32 { match self { Self::Carve { from, .. } | Self::Consent { from, .. } | Self::Take { from, .. } | Self::Cancel { from, .. } => *from } }
    pub fn digest(&self) -> [u8; 32] { *blake3::hash(format!("{self:?}").as_bytes()).as_bytes() }
}
#[derive(Clone, Debug)]
pub struct VaultRebalanceSig { pub stmt: RebalanceStatement, pub pubkey: Vec<u8>, pub sig: Vec<u8> }
impl VaultRebalanceSig { pub fn wire(&self) -> Vec<u8> { format!("{self:?}").into_bytes() } }
/// SIMULATED: the pairs after a part is added back, the same for every holder of the same openings
fn added_posts(parts: &[(u32, LedgerOpening, LedgerOpening)]) -> Option<Vec<RebalancePost>> {
    Some(parts.iter().map(|(a, now, p)| (*a, None, ([(now.0 + p.0) as u8; 4], [(now.2 + p.2) as u8; 4]))).collect())
}
/// SIMULATED validator set: each vault's seats with their bonds
#[derive(Clone, Default)]
pub struct Validators { pub seats: BTreeMap<u32, Vec<([u8; 32], u128)>> }
impl Validators {
    pub fn is_bonded_custodian(&self, id: &[u8; 32]) -> bool { self.seats.values().any(|m| m.iter().any(|(x, _)| x == id)) }
}
impl BondQuorum for Validators {
    fn bond_of(&self, id: &[u8; 32]) -> u128 { self.seats.values().flatten().filter(|(x, _)| x == id).map(|(_, w)| *w).sum() }
    fn total_bond(&self) -> u128 { self.seats.values().flatten().map(|(_, w)| *w).sum() }
    fn vault_count(&self) -> u32 { self.seats.keys().max().map_or(0, |v| v + 1) }
    fn vault(&self, v: u32) -> Option<(VaultQuorum, u128)> { self.seats.get(&v).map(|m| (VaultQuorum { members: m.clone() }, 0)) }
    fn has_vault(&self, v: u32) -> bool { self.seats.contains_key(&v) }
}
/// SIMULATED node: chain, seats, its own identity, its book, the chain tick and the window
pub struct Node {
    pub peg: PegLedger,
    pub validators: Validators,
    pub custodian_identity: Option<([u8; 32], Vec<u8>)>,
    pub rebalance_book: BTreeMap<[u8; 32], (RebalanceStatement, Vec<u8>, Vec<MintAttestor>)>,
    pub rebalance_relayed: VecDeque<[u8; 32]>,
    pub tick: u64,
    pub window: u64,
}
impl Node {
    pub fn custodian_id(&self) -> Option<[u8; 32]> { self.custodian_identity.as_ref().map(|(id, _)| *id).filter(|id| self.validators.is_bonded_custodian(id)) }
    pub fn vault_here(&self) -> u32 {
        self.custodian_id().and_then(|id| self.validators.seats.iter().find(|(_, m)| m.iter().any(|(x, _)| *x == id)).map(|(v, _)| *v)).unwrap_or(0)
    }
    pub fn chain_tick(&self) -> u64 { self.tick }
    pub fn vault_key_window_ticks(&self) -> u64 { self.window }
    pub fn vault_seats_sorted(&self, v: u32) -> Vec<[u8; 32]> {
        let mut s: Vec<[u8; 32]> = self.validators.seats.get(&v).map(|m| m.iter().map(|(x, _)| *x).collect()).unwrap_or_default();
        s.sort_unstable();
        s
    }
    fn rebalance_carve_posts(&self) -> Option<(u32, u32, Vec<RebalancePost>)> { None }
    /// SIMULATED: a seated custodian of a giving vault holds the part it carved and its ledger's opening
    fn rebalance_cancel_parts(&self) -> Option<Vec<(u32, LedgerOpening, LedgerOpening)>> {
        self.custodian_id()?;
        let slot = self.peg.vault_part(self.vault_here())?;
        Some(slot.legs.iter().map(|l| (l.asset, (5, [0; 4], 3, [0; 4]), (2, [0; 4], 1, [0; 4]))).collect())
    }
    fn vault_merge_due(&self) -> Option<(u32, u32)> { None }
    fn rebalance_room_for(&self, _from: u32) -> bool { false }
    fn rebalance_take_parts(&self, _from: u32) -> Option<Vec<(u32, LedgerOpening, LedgerOpening)>> { None }
//LANE_METHODS
}
pub mod btc {
    use std::collections::BTreeMap;
    pub struct Inp { pub txid: [u8; 32], pub vout: u32, pub address: String }
    pub struct Prop { pub inputs: Vec<Inp> }
    pub struct Rec { pub leaf_hash: [u8; 32] }
    pub struct Leaf { pub leaf_hash: [u8; 32] }
    pub struct Book { pub deposits: BTreeMap<String, ()>, pub addresses: BTreeMap<String, Rec> }
    /// SIMULATED: which vault each leaf belongs to
    pub struct BtcNode { pub leaf_vault: BTreeMap<[u8; 32], u32> }
    impl BtcNode { pub fn vault_of_btc_leaf(&self, h: &[u8; 32]) -> Option<u32> { self.leaf_vault.get(h).copied() } }
    pub struct Lane { pub book: Book }
    impl Lane {
        /// `verify_rebalance_move`'s own input checks, up to its read of the leaf (what follows reads the coin on the source)
        pub fn verify_inputs(&self, p: &Prop, node: &BtcNode, from: u32, home_leaf: &Leaf) -> Option<()> {
            let refuse = |_why: &str| None::<()>;
//VERIFY_SEG
            }
            Some(())
        }
        /// `propose_rebalance_move`'s own coin filter: the addresses whose coins it goes on to read
        pub fn scan(&self, node: &BtcNode, from: u32, home_leaf: &Leaf) -> Vec<String> {
            let mut eligible = Vec::new();
//SCAN_SEG
                eligible.push(address.clone());
            }
            eligible
        }
    }
}

const W: u64 = 100;
const A: u8 = 1; const B: u8 = 2; const C: u8 = 3; const D: u8 = 4; const E: u8 = 5; const F: u8 = 6;
const J1: u8 = 11; const J2: u8 = 12; const J3: u8 = 13; const J4: u8 = 14; const X: u8 = 50;
fn pk(n: u8) -> Vec<u8> { vec![n; 32] }
fn sk(n: u8) -> Vec<u8> { pqauth::secret_of(&pk(n)) }
fn id(n: u8) -> [u8; 32] { pqauth::pubkey_id(&pk(n)) }
fn seats(ms: &[(u8, u128)]) -> Vec<([u8; 32], u128)> { ms.iter().map(|(n, w)| (id(*n), *w)).collect() }
fn row(ms: &[(u8, u128)], since: u64, replaced: Option<u64>) -> VaultKeyRow {
    let mut m = seats(ms);
    m.sort_unstable();
    VaultKeyRow { members: m.iter().map(|x| x.0).collect(), btc: VaultBtcKey { leaf: [since as u8; 32], members: m }, xmr_address: Vec::new(), since_tick: since, replaced_tick: replaced, mixed_tick: 0 }
}
fn eq(ns: &[u8], w: u128) -> Vec<(u8, u128)> { ns.iter().map(|n| (*n, w)).collect() }
fn att(n: u8, msg: &[u8]) -> MintAttestor { MintAttestor { pubkey: pk(n), sig: pqauth::ml_dsa_sign(msg, &sk(n)).unwrap() } }
fn atts(sigs: &[VaultRebalanceSig]) -> Vec<MintAttestor> { sigs.iter().map(|s| MintAttestor { pubkey: s.pubkey.clone(), sig: s.sig.clone() }).collect() }
fn node(peg: &PegLedger, v: &Validators, me: u8, tick: u64) -> Node {
    Node { peg: peg.clone(), validators: v.clone(), custodian_identity: Some((id(me), Vec::new())), rebalance_book: BTreeMap::new(), rebalance_relayed: VecDeque::new(), tick, window: W }
}
fn cancels(n: &Node, me: u8, locked: bool) -> Vec<VaultRebalanceSig> {
    let none = |_: u32, _: u32| false;
    let moved = move |_: u32| locked;
    n.own_rebalance_sigs(&pk(me), &sk(me), &none, &moved).into_iter().filter(|s| matches!(s.stmt, RebalanceStatement::Cancel { .. })).collect()
}
fn legs(st: &RebalanceStatement) -> Vec<RebalanceLeg> {
    match st { RebalanceStatement::Cancel { posts, .. } => posts.iter().map(|(a, part, post)| RebalanceLeg { asset: *a, part: *part, post: *post }).collect(), _ => Vec::new() }
}
fn part() -> VaultPart { VaultPart { into: 2, opened_tick: 20, legs: vec![PartLeg { asset: 3 }] } }
/// vault 1: A..F made its key at 10; A..D left and J1..J4 joined, its key since 60 is E, F, J1..J4. Vault 2 receives. Vault 3:
/// three heavy and six light. Vault 4: three heavy (41..43) left after its key, three heavy newcomers (51..53) beside six light.
fn chain() -> (PegLedger, Validators) {
    let six = eq(&[A, B, C, D, E, F], 10);
    let after = eq(&[E, F, J1, J2, J3, J4], 10);
    let v2 = eq(&[21, 22, 23, 24, 25, 26], 10);
    let nine: Vec<(u8, u128)> = [(31, 300), (32, 300), (33, 300)].into_iter().chain((34..=39).map(|n| (n, 17))).collect();
    let four_old: Vec<(u8, u128)> = [(41, 300), (42, 300), (43, 300)].into_iter().chain((44..=49).map(|n| (n, 17))).collect();
    let four_now: Vec<(u8, u128)> = [(51, 300), (52, 300), (53, 300)].into_iter().chain((44..=49).map(|n| (n, 17))).collect();
    let mut peg = PegLedger::default();
    peg.keys.insert(1, vec![row(&six, 10, Some(60)), row(&after, 60, None)]);
    peg.keys.insert(2, vec![row(&v2, 5, None)]);
    peg.keys.insert(3, vec![row(&nine, 10, None)]);
    peg.keys.insert(4, vec![row(&four_old, 10, Some(60)), row(&four_now, 60, None)]);
    for v in [1, 3, 4] {
        peg.vault_parts.insert(v, part());
    }
    let mut s = BTreeMap::new();
    s.insert(1, seats(&after));
    s.insert(2, seats(&v2));
    s.insert(3, seats(&nine));
    s.insert(4, seats(&four_now));
    (peg, Validators { seats: s })
}
fn claim(failed: &mut u32, cid: &str, ok: bool, what: &str) {
    println!("{} {cid} {what}", if ok { "PASS" } else { "FAIL" });
    if !ok {
        *failed += 1;
    }
}

fn main() {
    let mut failed = 0u32;
    let v_ = pqauth::MlDsaVerifier;
    let (peg, v) = chain();
    let seated: Vec<VaultRebalanceSig> = [E, F, J1, J2, J3, J4].iter().flat_map(|m| cancels(&node(&peg, &v, *m, 120), *m, false)).collect();
    let s0 = seated[0].stmt.clone();
    let msg0 = peg.vault_cancel_msg(1, &PegLedger::rebalance_posts(&legs(&s0)));
    let door = |sigs: &[MintAttestor]| peg.check_vault_cancel(1, &legs(&s0), 120, W, &v, &v_, sigs);

    // C1, C2
    let same = seated.len() == 6 && seated.iter().all(|s| s.stmt == s0);
    let seats_met = peg::threshold_ok(&v.vault(1).unwrap().0, &v_, &msg0, &atts(&seated));
    let d1 = door(&atts(&seated));
    claim(&mut failed, "C1", same && seats_met && d1 != PegOutcome::ConfidentialPublished,
          &format!("membership changed: six seats each sign the one cancel ({same}), two thirds of the seats ({seats_met}); the door: {d1:?}"));
    let held: usize = [A, B, C, D].iter().map(|m| {
        let mut n = node(&peg, &v, *m, 120);
        for s in &seated { n.rebalance_sig_ingest(s, &v_); }
        cancels(&n, *m, true).len()
    }).sum();
    claim(&mut failed, "C2", held == 0, &format!("the four who signed the move hold their locks and co-sign nothing ({held} signatures)"));

    // C3, C4
    let mut co: Vec<VaultRebalanceSig> = Vec::new();
    for m in [A, B, C, D] {
        let mut n = node(&peg, &v, m, 120);
        for s in &seated { n.rebalance_sig_ingest(s, &v_); }
        co.extend(cancels(&n, m, false));
    }
    let exact = co.len() == 4 && co.iter().all(|s| s.stmt == s0);
    let mut fr = node(&peg, &v, E, 120);
    for s in &seated { fr.rebalance_sig_ingest(s, &v_); }
    let seats_only = fr.rebalance_entry_met(&s0, 1, &v_);
    let kept = co.len() == 4 && co.iter().all(|s| fr.rebalance_sig_ingest(s, &v_));
    let met = fr.rebalance_entry_met(&s0, 1, &v_);
    let d3 = met.as_ref().map(|a| door(a));
    claim(&mut failed, "C3", exact && kept && d3 == Some(PegOutcome::ConfidentialPublished),
          &format!("no move: the four who left co-sign the seats' statement ({exact}, {} of 4), the framer keeps them ({kept}); the door: {d3:?}", co.len()));
    let with = |ms: &[u8]| -> Vec<MintAttestor> { atts(&seated).into_iter().chain(atts(&co).into_iter().filter(|a| ms.iter().any(|m| pk(*m) == a.pubkey))).collect() };
    let (two, one) = (door(&with(&[A, B])), door(&with(&[A])));
    claim(&mut failed, "C4", two == PegOutcome::ConfidentialPublished && one != PegOutcome::ConfidentialPublished,
          &format!("the seats with two who left: {two:?}; with one: {one:?}"));

    // C5 Monero: the count
    let heavy: Vec<VaultRebalanceSig> = [31u8, 32, 33].iter().flat_map(|m| cancels(&node(&peg, &v, *m, 120), *m, false)).collect();
    let h0 = heavy.first().map(|s| s.stmt.clone());
    let w9: Vec<u128> = peg.vault_keys(3)[0].btc.members.iter().map(|m| m.1).collect();
    let (slots9, k9) = btc_tx::custody_slots(&w9).unwrap();
    let heavy_slots: u32 = peg.vault_keys(3)[0].members.iter().zip(&slots9).filter(|(m, _)| [31u8, 32, 33].iter().any(|n| id(*n) == **m)).map(|(_, s)| *s).sum();
    let d5 = h0.as_ref().map(|st| {
        let m = peg.vault_cancel_msg(3, &PegLedger::rebalance_posts(&legs(st)));
        (peg::threshold_ok(&v.vault(3).unwrap().0, &v_, &m, &atts(&heavy)), peg.check_vault_cancel(3, &legs(st), 120, W, &v, &v_, &atts(&heavy)))
    });
    let xmr6 = xmr_custody::threshold(9) == 6;
    claim(&mut failed, "C5", xmr6 && heavy_slots >= k9 && d5.is_some_and(|(s, d)| s && d != PegOutcome::ConfidentialPublished),
          &format!("Monero signs with 6 of 9 ({xmr6}); three heavy hold the weight and {heavy_slots} of {} slots (k {k9}); seats met, door: {d5:?}", slots9.iter().sum::<u32>()));

    // C6 the slots
    let now4: Vec<u8> = (51u8..=53).chain(44..=49).collect();
    let newc: Vec<VaultRebalanceSig> = now4.iter().flat_map(|m| cancels(&node(&peg, &v, *m, 120), *m, false)).collect();
    let w4: Vec<u128> = peg.vault_keys(4)[0].btc.members.iter().map(|m| m.1).collect();
    let (slots4, k4) = btc_tx::custody_slots(&w4).unwrap();
    let left_slots: u32 = peg.vault_keys(4)[0].members.iter().zip(&slots4).filter(|(m, _)| [41u8, 42, 43].iter().any(|n| id(*n) == **m)).map(|(_, s)| *s).sum();
    let d6 = newc.first().map(|s| s.stmt.clone()).map(|st| {
        let m = peg.vault_cancel_msg(4, &PegLedger::rebalance_posts(&legs(&st)));
        (peg::threshold_ok(&v.vault(4).unwrap().0, &v_, &m, &atts(&newc)), peg.check_vault_cancel(4, &legs(&st), 120, W, &v, &v_, &atts(&newc)))
    });
    claim(&mut failed, "C6", newc.len() == 9 && left_slots >= k4 && d6.is_some_and(|(s, d)| s && d != PegOutcome::ConfidentialPublished),
          &format!("the three who left signed Bitcoin with {left_slots} slots (k {k4}); newcomers and six light (6 of 9 members) hold the seats; door: {d6:?}"));

    // C7 the gate
    let gate = |rows: Vec<VaultKeyRow>, tick: u64| { let mut p = PegLedger::default(); p.keys.insert(1, rows); p.vault_parts.insert(1, part()); node(&p, &v, E, tick).rebalance_move_open(1) };
    let six = eq(&[A, B, C, D, E, F], 10);
    let after = eq(&[E, F, J1, J2, J3, J4], 10);
    let g = (gate(vec![row(&six, 10, None)], 30), gate(vec![row(&six, 10, Some(25)), row(&after, 25, None)], 30),
             gate(vec![row(&six, 10, Some(20)), row(&after, 20, None)], 30), gate(vec![row(&six, 10, None)], 69), gate(vec![row(&six, 10, None)], 70));
    claim(&mut failed, "C7", g == (true, false, true, true, false),
          &format!("open at 30 with the carve's key {}, after a take at 25 {}, after a take in the carve's block {}, at 69 {}, at 70 {}", g.0, g.1, g.2, g.3, g.4));

    // C8, C9 retire holds
    let mut rp = peg.clone();
    rp.keys.insert(2, vec![row(&eq(&[21, 22, 23, 24, 25, 26], 10), 2, Some(15)), row(&eq(&[21, 22, 23, 24, 25, 26], 10), 15, Some(30)), row(&eq(&[21, 22, 23, 24, 25, 26], 10), 30, None)]);
    let retire = |p: &PegLedger, vault: u32, since: u64| {
        let ms: Vec<u8> = if vault == 1 { vec![E, F, J1, J2, J3, J4] } else { vec![21, 22, 23, 24, 25, 26] };
        let m = p.vault_key_retire_msg(vault, since);
        p.check_vault_key_retire(vault, since, 200, W, &v, &v_, &ms.iter().map(|n| att(*n, &m)).collect::<Vec<_>>())
    };
    let mut closed = rp.clone();
    closed.vault_parts.clear();
    let (g_open, g_closed) = (retire(&rp, 1, 10), retire(&closed, 1, 10));
    claim(&mut failed, "C8", g_open != PegOutcome::ConfidentialPublished && g_closed == PegOutcome::ConfidentialPublished,
          &format!("the carve's key, replaced at 60, at 200: open slot {g_open:?}, slot gone {g_closed:?}"));
    let (r_after, r_before, r_closed) = (retire(&rp, 2, 15), retire(&rp, 2, 2), retire(&closed, 2, 15));
    claim(&mut failed, "C9", r_after != PegOutcome::ConfidentialPublished && r_before == PegOutcome::ConfidentialPublished && r_closed == PegOutcome::ConfidentialPublished,
          &format!("the receiver's key replaced at 30 (after the opening): {r_after:?}; replaced at 15 (before): {r_before:?}; the slot gone: {r_closed:?}"));

    // C10 signer and book
    let c10 = (fr.rebalance_signer_allowed(&s0, &id(A)), fr.rebalance_signer_allowed(&s0, &id(X)), fr.rebalance_signer_allowed(&s0, &id(J1)),
               node(&peg, &v, A, 120).rebalance_party(&s0), node(&peg, &v, X, 120).rebalance_party(&s0));
    claim(&mut failed, "C10", c10 == (true, false, true, true, false),
          &format!("signs: a member who left {}, a stranger {}, a newcomer {}; keeps the cancel: the member who left {}, a stranger {}", c10.0, c10.1, c10.2, c10.3, c10.4));

    // C11 the framer
    claim(&mut failed, "C11", seats_only.is_none() && met.is_some(), &format!("the framer's entry with the seats alone met {}, with the key's two thirds {}", seats_only.is_some(), met.is_some()));

    // C12 the co-signature, exactly
    let var = RebalanceStatement::Cancel { from: 1, posts: vec![(3, None, ([9; 4], [9; 4]))] };
    let var_msg = peg.vault_cancel_msg(1, &[(3, None, ([9; 4], [9; 4]))]);
    let var_sig = VaultRebalanceSig { stmt: var.clone(), pubkey: pk(J1), sig: pqauth::ml_dsa_sign(&var_msg, &sk(J1)).unwrap() };
    let mut na = node(&peg, &v, A, 120);
    for s in seated.iter().filter(|s| s.pubkey != pk(J1)) { na.rebalance_sig_ingest(s, &v_); }
    na.rebalance_sig_ingest(&var_sig, &v_);
    for s in &heavy { na.rebalance_sig_ingest(s, &v_); }
    let only = cancels(&na, A, false);
    let mut lone = node(&peg, &v, A, 120);
    lone.rebalance_sig_ingest(&var_sig, &v_);
    let lone_none = cancels(&lone, A, false).is_empty();
    let mut early = node(&peg, &v, A, 119);
    for s in &seated { early.rebalance_sig_ingest(s, &v_); }
    let e_own = cancels(&fr, E, false);
    let c12 = (only.len() == 1 && only[0].stmt == s0 && lone_none, cancels(&early, A, false).is_empty(), e_own.len() == 1, only.iter().all(|s| s.stmt.from() == 1));
    claim(&mut failed, "C12", c12 == (true, true, true, true),
          &format!("the seats' statement only, never a variant one seat signed (alone in the book: none) {}; none before the window {}; a seated member of the vault signs once {}; none for a key that does not name it {}", c12.0, c12.1, c12.2, c12.3));

    // C13 the row count
    let r6 = row(&six, 10, None);
    let m13 = b"m".to_vec();
    let s = |ns: &[u8]| ns.iter().map(|n| att(*n, &m13)).collect::<Vec<_>>();
    let forged = MintAttestor { pubkey: pk(E), sig: vec![0; 32] };
    let mut bare = r6.clone();
    bare.btc.members.clear();
    let rt = |r: &VaultKeyRow, a: &[MintAttestor]| peg::row_two_thirds(r, &v_, &m13, a);
    let c13 = (rt(&r6, &s(&[A, B, C, D])), rt(&r6, &s(&[A, B, C])), rt(&r6, &[s(&[A, B, C, D]), vec![forged]].concat()), rt(&r6, &s(&[A, A, B, C])), rt(&r6, &s(&[A, B, C, X])), rt(&bare, &s(&[A, B, C, D])), rt(&bare, &s(&[A, B, C])));
    claim(&mut failed, "C13", HAS_ROWS && c13 == (true, false, false, false, false, true, false),
          &format!("present {HAS_ROWS}: four {}, three {}, four and a forged one {}, a repeat {}, a stranger {}, no leaf four {} three {}", c13.0, c13.1, c13.2, c13.3, c13.4, c13.5, c13.6));

    // C14 Monero's threshold is the count's two thirds
    let c14 = (1..=16u128).all(|n| (0..=n).all(|t| quorum_math::two_thirds_met(t, n) == (t as u32 >= xmr_custody::threshold(n as usize))));
    claim(&mut failed, "C14", c14, "two_thirds_met of a count of 1..16 members is xmr_custody::threshold");

    // C15, C16 Bitcoin
    let (h, o, w2) = ([0xA1u8; 32], [0xA2u8; 32], [0xB1u8; 32]);
    let mut addresses = BTreeMap::new();
    for (a, l) in [("d", h), ("h", h), ("o", o), ("v", w2)] { addresses.insert(a.to_string(), btc::Rec { leaf_hash: l }); }
    let mut deposits = BTreeMap::new();
    deposits.insert("d".to_string(), ());
    let lane = btc::Lane { book: btc::Book { deposits, addresses } };
    let bn = btc::BtcNode { leaf_vault: [(h, 1u32), (o, 1), (w2, 2)].into_iter().collect() };
    let home = btc::Leaf { leaf_hash: h };
    let one = |a: &str| lane.verify_inputs(&btc::Prop { inputs: vec![btc::Inp { txid: [7; 32], vout: 0, address: a.to_string() }] }, &bn, 1, &home).is_some();
    let c15 = (one("h"), one("o"), one("v"), one("d"));
    claim(&mut failed, "C15", c15 == (true, false, false, false), &format!("the verifier takes an input under the current key {}, an older key's {}, another vault's {}, a deposit {}", c15.0, c15.1, c15.2, c15.3));
    let picked = lane.scan(&bn, 1, &home);
    claim(&mut failed, "C16", picked == vec!["h".to_string()], &format!("the proposer reads the coins of {picked:?}"));

    println!("{failed} claims failed");
    std::process::exit(if failed > 0 { 1 } else { 0 });
}
'''

ROW_STAND = '''
/// absent at this revision
pub fn row_two_thirds(_row: &VaultKeyRow, _verifier: &dyn PqVerifier, _msg: &[u8], _attestors: &[MintAttestor]) -> bool { false }
'''


def segment(text, start, end):
    i = text.index(start)
    return text[i:text.index(end, i)]


def build(rev, sabotage=''):
    t = {k: fw.src(rev, p) for k, p in FILES.items()}
    peg, lane, btc = t['peg'], t['lane'], t['btc']
    has_rows = 'pub fn row_two_thirds(' in peg
    peg_methods = ''.join(fw.method(peg, n) for n in ['check_vault_cancel', 'check_vault_key_retire']) \
        + ''.join(fw.optional(fw.method, peg, n) for n in ['vault_part_row', 'vault_part_holds_row'])
    peg_free = fw.top_fn(peg, 'threshold_ok') + fw.top_fn(peg, 'tally_attestors') + (fw.top_fn(peg, 'row_two_thirds') if has_rows else ROW_STAND)
    lane_methods = ''.join(fw.method(lane, n) for n in ['rebalance_move_open', 'own_rebalance_sigs', 'rebalance_sig_msg', 'rebalance_signer_allowed', 'rebalance_party',
                                                        'prune_rebalance_book', 'rebalance_sig_ingest', 'rebalance_entry_met']) \
        + ''.join(fw.optional(fw.method, lane, n) for n in ['rebalance_cancel_seated', 'rebalance_part_row_names', 'rebalance_cancel_cosigns'])
    verify = fw.method(btc, 'verify_rebalance_move')
    propose = fw.method(btc, 'propose_rebalance_move')
    parts = {
        '//QM\n': fw.grab(t['qm'], r'^pub const fn two_thirds_met\(.*?^}\n', 'two_thirds_met'),
        '//SLOTS\n': fw.grab(t['tx'], r'^pub const SLOT_TARGET: u32 = \d+;\n', 'SLOT_TARGET') + fw.top_fn(t['tx'], 'custody_slots'),
        '//XMRT\n': fw.top_fn(t['xmr'], 'threshold'),
        '//VQ\n': fw.grab(t['psm'], r'^impl BondQuorum for VaultQuorum \{.*?^\}\n', 'the vault quorum'),
        '//PEG_METHODS\n': peg_methods,
        '//PEG_FREE\n': peg_free,
        '//HAS_ROWS': 'true' if has_rows else 'false',
        '//LANE_METHODS\n': lane_methods,
        '//VERIFY_SEG\n': segment(verify, '        for (i, inp) in p.inputs.iter().enumerate() {\n', '            let Some(leaf) = self.book.leaves.get(&rec.leaf_hash)'),
        '//SCAN_SEG\n': segment(propose, "        'scan: for (address, coin) in &self.book.addresses {\n", '            let Some(utxos) = src.utxos(address) else { continue };'),
    }
    prog = PRELUDE
    for k, val in parts.items():
        assert prog.count(k) == 1, k
        prog = prog.replace(k, val)
    for pair in filter(None, sabotage.split('|||')):
        a, b = pair.split('=>>')
        if a not in prog:
            raise SystemExit(f'sabotage text not found: {a!r}')
        prog = prog.replace(a, b, 1)
    return prog


def run(rev='WORK', sabotage='', out=''):
    t0 = time.monotonic()
    p = fw.PIN / fw.ARCHIVES['blake3'][0]
    if hashlib.sha256(p.read_bytes()).hexdigest()[:16] != fw.ARCHIVES['blake3'][1]:
        print('the blake3 archive is not the pinned one')
        return 2
    prog = build(rev, sabotage)
    if out:
        Path(out).write_text(prog)
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'c.rs').write_text(prog)
        c = subprocess.run(['rustc', '+1.89', '--edition=2021', '-O', '-L', 'dependency=' + str(fw.PIN), '--extern', f'blake3={p}', 'c.rs', '-o', 'c'],
                           cwd=tmp, capture_output=True, text=True, timeout=120)
        if c.returncode:
            print('\n'.join(l for l in c.stderr.splitlines() if l.startswith('error') or l.lstrip().startswith('-->'))[:4000])
            return 2
        r = subprocess.run(['./c'], cwd=tmp, capture_output=True, text=True, timeout=20)
        print(r.stdout, end='')
        if r.returncode not in (0, 1):
            print(f'process ended {r.returncode}: {r.stderr[-1500:]}')
    print(f'Isolated only {rev} exit {r.returncode} {int((time.monotonic() - t0) * 1000)} ms (ML-DSA, seats, openings, locks and the door\'s proofs SIMULATED)')
    return r.returncode


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
