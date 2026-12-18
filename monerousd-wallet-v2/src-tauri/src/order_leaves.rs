//! ⭐⭐ NW1-KIND-e (lane eco, 2026-12-07; docs/NATIVE-ASSETS-CEX-OBSOLETE-DEEP-AUDIT-20261128.md, "NW1 REFUTED AND REDECIDED") —
//! THE BRIDGE COINS THIS WALLET HOLDS, AS ORDER LEAVES.
//!
//! A bridge coin exists on MonerousD only as an ORDER LEAF: a note of kind `ORDER_KIND` (`peg::mint_kind_of`) that the coin's
//! deposit and a coin claim lay, and that only the coin's order and its burn open (the decider's pins `nw1_kind_a_…`,
//! `nw1_kind_b_…`, `nw1_kind_d_…`; no branch of the payment row opens one: `nw1_kind_an_order_leaf_is_opened_by_no_branch_of_the_
//! payment_row`). It is never a payment, so it never enters the owned set (`ScanState::owned`, whose readers pay, count USDm and
//! claim a slot): it is held HERE, a set of its own, by the vault notes' shape (`vault_ops::recognise`) — a payment that takes an
//! order leaf is unrepresentable, never filtered at a reader.
//!
//! ONE SOURCE OF TRUTH: the chain's records. This set is a cache rebuilt from them: every entry is re-opened from the note's own
//! bytes under this wallet's scan key (`pq::scan_order_leaf`: the commitment re-derived at the order kind, so the disk is never
//! trusted for value, asset or kind); the per-seed sibling store only saves the rescan. A leaf stops being spendable when its
//! nullifier is held spent (`PROVEN_SPENT`, read by the caller) or this wallet's own order or burn that spends it was accepted
//! (`mark_spending`); it is spendable again if that object is refused before any block (`unmark_spending`).
//! AFTER A YEAR of reorgs, restarts and joins: what accumulates is this wallet's own leaves (one ~1.2 KB note each); a spent one
//! leaves at the next prune (`forget_spent`); what can disagree with the chain is a leaf marked spending whose object never
//! landed, released by that order's own resolution (its claim or refund lays the coin back as a fresh leaf); a restore re-finds
//! every leaf by its OLI clue (the deposit's `mint_owner_clue`, the claim's self-note record), so a lost file loses nothing.
//! S-WALLET-SCOPE: held under the open wallet's key id in memory and in the file's name (`notes-<kid>-<chain>-leaves.dat`).
//! DIGITAL-CASH-PRIVACY-REVIEWED: wallet-local; encrypted at rest under the scan key (`note_store`'s own format); nothing is sent.
//! SCALE: one entry a coin note this wallet holds; one extra ML-KEM decapsulation for a scanned candidate that is not an owned
//! note, never a node ask.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use usdmd_node::spend_frontier::Digest4;

use crate::pq;

/// One coin this wallet holds as an order leaf, as its scan re-opened it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderLeaf {
    /// The coin's atomic units (satoshi, piconero).
    pub amount: u64,
    /// The coin's tag (`wrapped_asset_tag_u32(ledger)`), bound by the note's own commitment.
    pub asset: [u64; 3],
    /// The note's KEM seed: with the wallet's `(ask, nk)` it completes the owner its order or burn proves.
    pub seed: Digest4,
    /// Its public nullifier `P(nk, cm)` (the commitment AT the order kind), what its order or burn retires.
    pub nf: [u8; 32],
    /// The note's own bytes (its commitment first).
    pub note: Vec<u8>,
}

impl OrderLeaf {
    /// The note's commitment: its first 32 bytes.
    #[must_use]
    pub fn cm(&self) -> [u8; 32] {
        let mut cm = [0u8; 32];
        if let Some(c) = self.note.get(..32) {
            cm.copy_from_slice(c);
        }
        cm
    }
}

/// The open wallet's leaves and the ones its own accepted objects are spending.
struct Held {
    key_id: [u8; 32],
    leaves: Vec<OrderLeaf>,
    spending: HashSet<[u8; 32]>,
}

/// O1-FOOTPRINT-REVIEWED: one entry a coin note THIS wallet holds (its own money), rebuilt from the chain's bytes at every open.
static HELD: Mutex<Option<Held>> = Mutex::new(None);

/// The sibling of a wallet's note store that keeps its order leaves (`notes-<kid>-<chain>.dat` → `…-leaves.dat`): the same key
/// id and chain in its name, so many seeds on one device never read each other's coins.
#[must_use]
pub fn leaves_path(store: &Path) -> PathBuf {
    let stem = store.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "notes".to_string());
    store.with_file_name(format!("{stem}-leaves.dat"))
}

/// Re-open `note` as one of this wallet's order leaves: `None` unless its commitment opens at the order kind under this wallet's
/// keys. The nullifier is `P(nk, cm)` of the commitment the note carries, which `scan_order_leaf` just re-derived.
#[must_use]
pub fn open_leaf(view: &pq::NoteView, dk: &[u8], note: &[u8]) -> Option<OrderLeaf> {
    let (amount, seed, asset) = pq::scan_order_leaf(note, dk, &view.spk)?;
    let cm: [u8; 32] = note.get(..32)?.try_into().ok()?;
    let leaf = crate::pq_spend::cm_bytes_to_leaf(&cm);
    let nf = usdmd_node::spend_frontier::leaf_to_cm_bytes(usdm_decider::whir_rec_block::note_nullifier(&view.nk, &leaf));
    Some(OrderLeaf { amount, asset, seed, nf, note: note.to_vec() })
}

fn with_held<T>(key_id: &[u8; 32], f: impl FnOnce(&mut Held) -> T) -> T {
    let mut g = HELD.lock().unwrap_or_else(|e| e.into_inner());
    let h = match g.take() {
        Some(h) if h.key_id == *key_id => h,
        _ => Held { key_id: *key_id, leaves: Vec::new(), spending: HashSet::new() },
    };
    let h = g.insert(h);
    f(h)
}

fn save_held(h: &Held, dk: &[u8], store: &Path) {
    let recs: Vec<(Vec<u8>, u64)> = h.leaves.iter().map(|l| (l.note.clone(), u64::MAX)).collect();
    crate::note_store::save(&leaves_path(store), dk, 0, &recs, &[]);
}

/// The scan pass's door: `Some(cm)` when `note` is one of this wallet's order leaves (held from now on, and saved when new), so
/// the member book wants its witness as it wants an owned note's; `None` for every other note.
pub fn recognise(key_id: &[u8; 32], view: &pq::NoteView, dk: &[u8], store: &Path, note: &[u8]) -> Option<[u8; 32]> {
    let leaf = open_leaf(view, dk, note)?;
    let cm = leaf.cm();
    with_held(key_id, |h| {
        if !h.leaves.iter().any(|l| l.cm() == cm) {
            h.leaves.push(leaf);
            save_held(h, dk, store);
        }
    });
    Some(cm)
}

/// The wallet-open load: this wallet's saved leaves, each re-opened from its own bytes (a byte that does not re-open is not
/// held). Returns how many are held.
pub fn load(key_id: &[u8; 32], view: &pq::NoteView, dk: &[u8], store: &Path) -> usize {
    let saved = crate::note_store::load(&leaves_path(store), dk).map(|(_, recs, _)| recs).unwrap_or_default();
    with_held(key_id, |h| {
        for (note, _) in &saved {
            if let Some(leaf) = open_leaf(view, dk, note) {
                if !h.leaves.iter().any(|l| l.cm() == leaf.cm()) {
                    h.leaves.push(leaf);
                }
            }
        }
        h.leaves.len()
    })
}

/// The leaves of `leaves` a new object may spend: not spending, not held spent. Pure: pinned directly.
#[must_use]
pub fn spendable_of(leaves: &[OrderLeaf], spending: &HashSet<[u8; 32]>, held_spent: &HashSet<[u8; 32]>) -> Vec<OrderLeaf> {
    leaves.iter().filter(|l| !spending.contains(&l.nf) && !held_spent.contains(&l.nf)).cloned().collect()
}

/// The open wallet's spendable leaves.
#[must_use]
pub fn spendable(key_id: &[u8; 32], held_spent: &HashSet<[u8; 32]>) -> Vec<OrderLeaf> {
    with_held(key_id, |h| spendable_of(&h.leaves, &h.spending, held_spent))
}

/// The coins this wallet holds as order leaves, by asset (what it shows as each coin's amount in the bridge).
#[must_use]
pub fn balances(key_id: &[u8; 32], held_spent: &HashSet<[u8; 32]>) -> BTreeMap<[u64; 3], u64> {
    let mut b: BTreeMap<[u64; 3], u64> = BTreeMap::new();
    for l in spendable(key_id, held_spent) {
        let v = b.entry(l.asset).or_insert(0);
        *v = v.saturating_add(l.amount);
    }
    b
}

/// ⭐⭐ NW1-SPLIT-YIELD — every leaf of `asset` this wallet still HOLDS, by nullifier and amount: not proven spent, whether or not an
/// object of this wallet is spending it now (a burn's leaf in flight is held until its block folds: its rung is still in its payout's
/// `left`; an order's leaf in flight leaves only with what that order deals, `defi_buy::coin_held_for_plans`).
#[must_use]
pub fn held_of(key_id: &[u8; 32], held_spent: &HashSet<[u8; 32]>, asset: [u64; 3]) -> Vec<([u8; 32], u64)> {
    with_held(key_id, |h| h.leaves.iter().filter(|l| l.asset == asset && !held_spent.contains(&l.nf)).map(|l| (l.nf, l.amount)).collect())
}

/// The smallest spendable leaf of `asset` worth at least `at_least`, if any. Pure: pinned directly.
#[must_use]
pub fn select_of(spendable: &[OrderLeaf], asset: [u64; 3], at_least: u64) -> Option<OrderLeaf> {
    spendable.iter().filter(|l| l.asset == asset && l.amount >= at_least).min_by_key(|l| l.amount).cloned()
}

/// The held leaf whose nullifier is `nf`, spending or not (an order dealt again names the leaf it already spends).
#[must_use]
pub fn leaf_by_nf(key_id: &[u8; 32], nf: &[u8; 32]) -> Option<OrderLeaf> {
    with_held(key_id, |h| h.leaves.iter().find(|l| l.nf == *nf).cloned())
}

/// Mark the leaf retired by `nf` as spending: an object of this wallet that spends it was accepted.
pub fn mark_spending(key_id: &[u8; 32], nf: [u8; 32]) {
    with_held(key_id, |h| {
        h.spending.insert(nf);
    });
}

/// The object spending `nf` was refused before any block: the leaf is spendable again.
pub fn unmark_spending(key_id: &[u8; 32], nf: &[u8; 32]) {
    with_held(key_id, |h| {
        h.spending.remove(nf);
    });
}

/// Drop every leaf whose nullifier the chain holds spent, and save. Returns how many left.
pub fn forget_spent(key_id: &[u8; 32], dk: &[u8], store: &Path, held_spent: &HashSet<[u8; 32]>) -> usize {
    with_held(key_id, |h| {
        let before = h.leaves.len();
        h.leaves.retain(|l| !held_spent.contains(&l.nf));
        let gone = before - h.leaves.len();
        if gone > 0 {
            h.spending.retain(|nf| !held_spent.contains(nf));
            save_held(h, dk, store);
        }
        gone
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips203::traits::{KeyGen as _, SerDes as _};

    fn kp(seed: u8) -> (Vec<u8>, Vec<u8>, pq::NoteKeys) {
        let (ek, dk) = fips203::ml_kem_768::KG::keygen_from_seed([seed; 32], [seed ^ 0xff; 32]);
        (ek.into_bytes().to_vec(), dk.into_bytes().to_vec(), pq::NoteKeys::from_entropy(&[seed; 32]))
    }

    /// ⭐⭐ NW1-KIND-e — A COIN IS HELD AS AN ORDER LEAF, NEVER AS AN OWNED NOTE, AND THE SEED THAT HOLDS IT IS THE ONLY ONE THAT
    /// SEES IT. The coin note the deposit seals at the order kind is re-opened here (amount, asset, the nullifier of its OWN
    /// commitment), and the owned-note scanner every payment, balance and slot reads (`scan_note_full_asset`) does NOT open it; a
    /// plain coin note is not a leaf; another seed opens neither. The leaf survives a reopen through its sibling store, which a
    /// second seed's key cannot read (S-WALLET-SCOPE); a leaf an accepted object spends, or the chain holds spent, is not
    /// selectable, and comes back when that object is refused. CALIBRATION: the plain coin note IS opened by the owned scanner.
    /// TWO-PARTY-REVIEWED: the coin's note is sealed by THIS wallet to itself (the deposit, `seal_note_full_asset_kind` with its own
    /// scan key) and the node only binds its commitment; the second party — the custody's mint landing the leaf on a peer node,
    /// this wallet re-finding it — is the real-node check `btc-bridge` and the UI flow `ui-live-btc-deposit`.
    #[test]
    fn nw1_kind_e_a_coin_is_held_as_an_order_leaf_and_never_as_an_owned_note() {
        let (ek, dk, keys) = kp(41);
        let (_ek2, dk2, keys2) = kp(42);
        let view = keys.view();
        let btc = usdm_decider::whir_rec_block::wrapped_asset_tag_u32(usdmd_node::peg::COIN_BTC_ASSET_ID);
        let kind = usdmd_node::peg::mint_kind_of(usdmd_node::peg::COIN_BTC_ASSET_ID);
        assert_eq!(kind, usdm_decider::whir_rec_block::ORDER_KIND, "calibration: a BTC mint lays an order leaf");
        let (leaf_note, opening) = pq::seal_note_full_asset_kind(&ek, &keys.spk, 90_000, btc, kind).expect("seals");
        let (plain_note, _) = pq::seal_note_full_asset(&ek, &keys.spk, 90_000, btc).expect("seals");
        // the leaf opens here, at its own commitment, and nowhere a payment reads
        let leaf = open_leaf(&view, &dk, &leaf_note).expect("⛔ the deposit's coin note is not an order leaf of this wallet");
        assert_eq!((leaf.amount, leaf.asset), (90_000, btc));
        assert_eq!(
            leaf.cm(),
            usdmd_node::spend_frontier::leaf_to_cm_bytes(usdm_decider::whir_rec_block::order_leaf_cm(90_000, btc, opening)),
            "⛔ the leaf's commitment is not the order leaf the coin's mint lays"
        );
        assert!(pq::scan_note_full_asset(&leaf_note, &dk, &keys.spk).is_none(), "⛔ NW1-KIND-e: an owned-note scanner opened an order leaf");
        assert!(pq::scan_note_full_asset(&plain_note, &dk, &keys.spk).is_some(), "calibration: the plain coin note is an owned note");
        assert!(open_leaf(&view, &dk, &plain_note).is_none(), "⛔ a plain coin note read as an order leaf");
        assert!(open_leaf(&keys2.view(), &dk2, &leaf_note).is_none(), "⛔ another seed opened this wallet's leaf");
        // its nullifier is its own commitment's, never the plain note's
        assert_ne!(leaf.nf, view.nullifier(90_000, btc, &leaf.seed), "⛔ the leaf's nullifier is the plain note's");
        // held through the scan door and a reopen; another seed's key reads nothing from the store
        let dir = std::env::temp_dir().join(format!("nw1e-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let store = dir.join("notes-aaaaaaaaaaaa-chain.dat");
        let (kid, kid2) = ([1u8; 32], [2u8; 32]);
        assert_eq!(recognise(&kid, &view, &dk, &store, &leaf_note), Some(leaf.cm()));
        assert_eq!(recognise(&kid, &view, &dk, &store, &plain_note), None, "⛔ the scan door took a plain note as a leaf");
        assert!(leaves_path(&store).exists(), "⛔ the leaf was not saved");
        *HELD.lock().unwrap_or_else(|e| e.into_inner()) = None; // the process ends
        assert_eq!(load(&kid2, &keys2.view(), &dk2, &store), 0, "⛔ another seed read this wallet's leaves");
        assert_eq!(load(&kid, &view, &dk, &store), 1, "⛔ the leaf did not survive a reopen");
        let none = HashSet::new();
        assert_eq!(balances(&kid, &none).get(&btc).copied(), Some(90_000));
        assert_eq!(select_of(&spendable(&kid, &none), btc, 80_000).map(|l| l.nf), Some(leaf.nf));
        assert_eq!(select_of(&spendable(&kid, &none), btc, 90_001), None, "a leaf below the amount is not selected");
        // an accepted object that spends it, then its refusal; the chain's spent answer, then the prune
        mark_spending(&kid, leaf.nf);
        assert!(spendable(&kid, &none).is_empty(), "⛔ a leaf an accepted order spends was selectable again");
        unmark_spending(&kid, &leaf.nf);
        assert_eq!(spendable(&kid, &none).len(), 1, "⛔ a refused order's leaf did not come back");
        let spent: HashSet<[u8; 32]> = [leaf.nf].into_iter().collect();
        assert!(spendable(&kid, &spent).is_empty(), "⛔ a leaf the chain holds spent was selectable");
        assert_eq!(forget_spent(&kid, &dk, &store, &spent), 1);
        *HELD.lock().unwrap_or_else(|e| e.into_inner()) = None;
        assert_eq!(load(&kid, &view, &dk, &store), 0, "⛔ a spent leaf came back after a reopen");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ⭐⭐ NW1-SPLIT (lane eco, 2026-12-07) — A SWAP'S CHANGE IS THIS WALLET'S OWN LEAF, AT THE COMMITMENT THE ORDER'S PROOF STATES.
    /// The change `deal_order` seals to this wallet (`seal_note_full_asset_kind_seeded` at ORDER_KIND under its own spend key)
    /// carries exactly `OrderDealing::change_cm` of the order's owner `(ask, nk)` and the KEM's seed — the commitment the order's
    /// share proof publishes and `order_parts_change` checks — and opens here as an order leaf with that seed and the nullifier
    /// the circuit derives, `P(nk, cm)`; another seed opens nothing. CALIBRATION: the same order at another seed states another
    /// commitment (the seed is bound).
    /// TWO-PARTY-REVIEWED: the wallet's sealing against the PROVER's own statement (`br15_audit::OrderDealing::change_cm`, the
    /// commitment every node's order door verifies); the chain laying the change on a peer and this wallet re-finding it is the
    /// real-node check `ui-live-swap` owes (docs/NATIVE-ASSETS-CEX-OBSOLETE-DEEP-AUDIT-20261128.md "NW1-SPLIT").
    #[test]
    fn nw1_split_a_swaps_change_is_this_wallets_own_leaf_at_the_proofs_commitment() {
        let (ek, dk, keys) = kp(43);
        let (_ek2, dk2, keys2) = kp(44);
        let view = keys.view();
        let btc = usdm_decider::whir_rec_block::wrapped_asset_tag_u32(usdmd_node::peg::COIN_BTC_ASSET_ID);
        let order_kind = usdm_decider::whir_rec_block::ORDER_KIND;
        let o = keys.owner([7; 8]);
        let (note, _opening, seed) = pq::seal_note_full_asset_kind_seeded(&ek, &keys.spk, 30_000, btc, order_kind).expect("seals");
        let mut d = usdmd_node::defi_custody::deal_order_on(0, false, 70_000, 0, [1; 8], 4, 1, &[9; 32]);
        d.y_tag = btc;
        d.order_leaf = true;
        d.owner = [o.ask, o.nk, o.seed];
        d.change = 30_000;
        d.change_seed = seed;
        let cm = d.change_cm();
        assert_eq!(&note[..32], usdmd_node::spend_frontier::leaf_to_cm_bytes(cm).as_slice(), "⛔ NW1-SPLIT: the sealed change is not the commitment the order's proof states");
        let leaf = open_leaf(&view, &dk, &note).expect("⛔ NW1-SPLIT: the change is not an order leaf of this wallet");
        assert_eq!((leaf.amount, leaf.asset, leaf.seed), (30_000, btc, seed), "⛔ the change opened at another value, coin or seed");
        assert_eq!(
            leaf.nf,
            usdmd_node::spend_frontier::leaf_to_cm_bytes(usdm_decider::whir_rec_block::poseidon_pair(o.nk, cm)),
            "⛔ the change's nullifier is not the circuit's P(nk, cm)"
        );
        assert!(pq::scan_note_full_asset(&note, &dk, &keys.spk).is_none(), "⛔ the change read as an owned note a payment spends");
        assert!(open_leaf(&keys2.view(), &dk2, &note).is_none(), "⛔ another seed opened this wallet's change");
        d.change_seed = [5; 8];
        assert_ne!(usdmd_node::spend_frontier::leaf_to_cm_bytes(d.change_cm()), usdmd_node::spend_frontier::leaf_to_cm_bytes(cm), "calibration: the seed is bound");
    }
}
