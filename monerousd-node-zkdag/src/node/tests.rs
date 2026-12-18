// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! `node::tests` moved VERBATIM out of node.rs (user 2026-10-27, lever 5); its path is unchanged.
use super::*;
use crate::block::BlockHeader;
use crate::mempool::PqTx;

#[test]
fn restored_resolver_fetches_only_the_missing_roots() {
    let mut n = Node::new(crate::block::genesis_block()).unwrap();
    let mut saved = n.export_snapshot().expect("synthetic genesis snapshot");
    let mut first = crate::spend_frontier::Digest4::default();
    first[0] = 101;
    let mut second = first;
    second[0] += 1;
    assert!(saved.spend_frontier.append_subtree(Node::RECORD_SUBTREE_LEVEL, first));
    assert!(saved.spend_frontier.append_subtree(Node::RECORD_SUBTREE_LEVEL, second));
    assert!(n.restore_snapshot(saved));
    let mut pending = n.wanted_record_ids();
    assert!(pending.iter().all(|id| n.da_record_ordinal(*id).is_none()));
    pending.push(40_088);
    assert!(n.adopt_sidecar_row(1, 40_088));
    assert!(n.da_record_notes(40_088).is_none());
    assert_eq!(n.wanted_record_ids(), pending);
    assert_eq!(n.da_membership_acc_at_ordinal(1), None);
    assert_eq!(n.block_root_at_ordinal(1), None);
    n.ensure_roots_run_span_for_wants();
    assert_eq!(n.roots_run_ask_range(), Some((1, 2)), "missing scheduled roots");
    assert!(!n.accept_fetched_root_run(1, &[]));
    n.ensure_roots_run_span_for_wants();
    assert_eq!(n.roots_run_ask_range(), Some((1, 2)));
    assert!(n.accept_fetched_root_run(1, &[first, second]));
    assert_eq!(n.block_root_at_ordinal(1), Some(first));
    n.ensure_roots_run_span_for_wants();
    assert!(n.roots_run_closed());
    assert_eq!(n.wanted_record_ids(), pending, "the bytes are still owed after the roots arrive");
}

#[test]
fn restored_resolver_with_a_membership_step_keeps_direct_delivery() {
    let mut n = Node::new(crate::block::genesis_block()).unwrap();
    let mut saved = n.export_snapshot().unwrap();
    let mut root = crate::spend_frontier::Digest4::default();
    root[0] = 19;
    assert!(saved.spend_frontier.append_subtree(Node::RECORD_SUBTREE_LEVEL, root));
    assert!(n.restore_snapshot(saved));
    assert!(n.adopt_sidecar_row(1, 40_092));
    assert!(n.da_record_notes(40_092).is_none());
    assert!(n.wanted_record_ids().contains(&40_092));
    assert!(n.da_membership_acc_at_ordinal(0).is_some());
    assert!(n.da_membership_acc_at_ordinal(1).is_some());
    n.ensure_roots_run_span_for_wants();
    assert_eq!(n.roots_run_ask_range(), None);
    assert!(n.roots_run_closed());
}

#[test]
fn a_resolver_miss_beyond_the_frontier_waits_for_no_unrelated_span() {
    let mut n = Node::new(crate::block::genesis_block()).unwrap();
    let mut saved = n.export_snapshot().unwrap();
    let mut root = crate::spend_frontier::Digest4::default();
    root[0] = 23;
    assert!(saved.spend_frontier.append_subtree(Node::RECORD_SUBTREE_LEVEL, root));
    assert!(n.restore_snapshot(saved));
    assert!(n.adopt_sidecar_row(2, 40_096));
    assert!(n.da_record_notes(40_096).is_none());
    assert!(n.wanted_record_ids().contains(&40_096));
    n.ensure_roots_run_span_for_wants();
    assert_eq!(n.roots_run_ask_range(), None);
    assert!(n.roots_run_closed());
}

#[test]
fn refill_after_adopt_recovers_both_lookups_without_moving_the_prefix() {
    let mut n = Node::new(crate::block::genesis_block()).unwrap();
    let rid = |o: u64| 40_000 + 4 * o;
    for o in 544..=581 {
        assert!(n.adopt_sidecar_row(o, rid(o)));
    }
    assert_eq!(n.reorg_purge_da_above(544), 37);
    assert_eq!(n.da_addr_at_ordinal(544), Some(rid(544)));
    assert_eq!(n.da_record_ordinal(rid(544)), Some(544));
    assert_eq!(n.da_addr_at_ordinal(581), None);
    let fresh = (545..=581).filter(|&o| n.adopt_sidecar_row(o, rid(o))).count();
    n.name_sidecar_page_holes(545, 582);
    let missing = (545..=581).filter(|&o| n.da_addr_at_ordinal(o) != Some(rid(o))).count();
    assert_eq!((fresh, missing), (37, 0), "full sidecar page must refill the purged span");
    assert!(!n.adopt_sidecar_row(544, rid(581)));
    assert!(!n.adopt_sidecar_row(581, rid(582)));
    assert_eq!(n.da_addr_at_ordinal(544), Some(rid(544)));
    assert_eq!(n.da_addr_at_ordinal(581), Some(rid(581)));
    assert_eq!(n.da_record_ordinal(rid(581)), Some(581));
    assert_eq!(n.da_record_ordinal(rid(582)), None);
}

#[test]
fn refill_after_full_purge_can_relocate_a_record() {
    let mut n = Node::new(crate::block::genesis_block()).unwrap();
    assert!(n.adopt_sidecar_row(18, 40_800));
    assert!(n.reorg_purge_da_above(0) > 0);
    assert_eq!(n.da_record_ordinal(40_800), None, "old forward lookup survived purge");
    assert!(n.adopt_sidecar_row(20, 40_800));
    assert_eq!(n.da_addr_at_ordinal(18), None);
    assert_eq!(n.da_addr_at_ordinal(20), Some(40_800));
    assert_eq!(n.da_record_ordinal(40_800), Some(20));
    assert!(!n.adopt_sidecar_row(18, 40_800));
    assert_eq!(n.da_addr_at_ordinal(18), None);
}

#[test]
fn refill_resets_only_derived_suffix_positions() {
    let mut n = Node::new(crate::block::genesis_block()).unwrap();
    for o in 1..=3 {
        let addr = o * 400;
        assert!(n.adopt_sidecar_row(o, addr));
        n.da_leafstart_mem.insert(addr, 30 * o);
        n.da_store_membership_acc(o, [o; 8]);
    }
    let prefix = n.da_macc_first;
    assert_eq!(n.sidecar_cursor(), 4);
    assert_eq!(n.reorg_purge_da_above(1), 2);
    assert_eq!(n.sidecar_cursor(), 2);
    assert_eq!(n.da_leafstart_mem.get(&400), Some(&30));
    assert_eq!(n.da_leafstart_mem.get(&800), None);
    assert_eq!(n.da_macc_first, prefix);
    assert_eq!(n.da_macc_fwd_mem.get(&1), Some(&[1; 8]));
    assert_eq!(n.da_macc_rev_mem.get(&[1; 8]), Some(&1));
    assert_eq!(n.da_macc_fwd_mem.get(&2), None);
    assert_eq!(n.da_macc_rev_mem.get(&[2; 8]), None);
    assert_eq!(n.reorg_purge_da_above(1), 0);
    assert!(n.adopt_sidecar_row(2, 1200));
    assert_eq!(n.sidecar_cursor(), 3);
    assert_eq!(n.da_addr_at_ordinal(3), None);
    assert_eq!(n.reorg_purge_da_above(0), 2);
    assert_eq!(n.sidecar_cursor(), 1);
    assert!(n.da_macc_first.is_none());
    assert!(n.da_macc_rev_mem.is_empty());
    assert!(n.da_leafstart_mem.is_empty());
}

#[test]
fn folded_uniform_ring_matches_the_full_digest_after_a_change_or_rewind() {
    let n = usdm_decider::member_ledger::member_ledger_ring().unwrap().ring();
    let mut roots = vec![[17u64; 8]; n];
    let check = |rows: &[crate::spend_frontier::Digest4]| {
        let actual = Node::fold_ring_commit(rows);
        assert_eq!(actual, crate::member_transition::ring_commit_of(rows));
        actual
    };
    assert_eq!(check(&[]), None);
    let full = check(&roots).unwrap();
    for len in [1, n / 2, n] {
        assert_eq!(check(&roots[..len]), Some(full));
    }
    roots[n / 2][2] += 1;
    assert_ne!(check(&roots).unwrap(), full);
    assert_eq!(check(&roots[..n / 2]), Some(full));
    roots.fill([18; 8]);
    assert_ne!(check(&roots).unwrap(), full);
    roots.push([18; 8]);
    assert_eq!(check(&roots), None);
}


/// Snapshot only. A retained final score is insufficient while the fold is
/// behind that block or still points to a branch the node has left.
pub fn observed_final(node: &Node) -> Option<(crate::block::BlockId, u64)> {
    let dag = node.dag();
    let tip = dag.selected_tip()?;
    let cursor = node.fold_chain_tip?;
    let id = node.user_final_block()?;
    let score = node.user_final_height();
    (score > 0 && dag.get(&id)?.blue_score == score && dag.get(&cursor).is_some()
        && dag.selected_chain_through(&tip, &cursor)
        && dag.selected_chain_through(&cursor, &id)).then_some((id, score))
}

/// Test-local comparison for a direct coin mint. Only the custodian id and
/// a predicate leave the read. Neither openings nor blinds are reported.
pub fn native_credit_check(node: &Node, vault: u32, asset: u32, credit: u64)
    -> Option<([u8; 32], impl Fn(&Node) -> bool + use<>)>
{
    let me = node.custodian_id()?;
    let position = move |n: &Node| {
        if n.custodian_id()? != me || n.vault_here() != vault || !n.my_custody_vault()?.contains(&me) {
            return None;
        }
        let (reserve, _, minted, _) = n.fresh_opening_for_asset(asset)?;
        (reserve >= minted).then_some((reserve, minted))
    };
    if credit == 0 || !crate::peg::PegLedger::is_coin_ledger(asset) { return None; }
    let (reserve, minted) = position(node)?;
    let delta = u128::from(credit);
    let expected = (reserve.checked_add(delta)?, minted.checked_add(delta)?);
    Some((me, move |n: &Node| position(n) == Some(expected)))
}

/// Private custodian readback for the native-cover journey. Compare only
/// chain commitments and public inputs. No opening leaves this function.
/// This checks the local arithmetic in addition to the on-chain mark.
pub fn observed_native_cover(node: &Node, vault: u32, funded: u32) -> Option<([u8; 32], impl Eq)> {
    use crate::psm::BondQuorum;
    let me = node.custodian_id()?;
    if node.vault_here() != vault || !node.my_custody_vault()?.contains(&me) { return None; }
    let peg = node.peg();
    let period = peg.cover_period_open()?;
    if peg.custody_covered(vault) != Some(period) { return None; }
    let (_, forfeit) = node.validators().vault(vault)?;
    let epoch = node.current_price_epoch();
    let mut commitments = Vec::new();
    let mut liabilities = Vec::new();
    for &asset in crate::peg::CUSTODY_LEDGER_KINDS {
        let pair = peg.vault_pair(vault, asset)?;
        let price = if crate::peg::PegLedger::is_coin_ledger(asset) && peg.vault_ledger_moved(vault, asset) {
            let row = crate::bridge_assets::by_coin_ledger(asset)?;
            let mark = peg.price_mark_for(row.price_mark)?;
            if mark.epoch_id > epoch || epoch - mark.epoch_id > 1 { return None; }
            let value = peg.coin_reference_price(asset)?;
            let (reserve, _, minted, _) = node.fresh_opening_for_asset(asset)?;
            if reserve < minted { return None; }
            liabilities.push((asset, minted));
            Some((mark.epoch_id, mark.price, value))
        } else { None };
        commitments.push((asset, pair, price));
    }
    if !liabilities.iter().any(|&(id, amount)| id == funded && amount > 0)
        || !peg.vault_coin_bound_holds(forfeit, &liabilities)? { return None; }
    Some((me, (period, vault, forfeit, peg.vault_cover_value(forfeit)?, commitments)))
}

/// Local fixture observation only. No RPC, no record request and no index repair.
/// The caller keeps the last address only for the lifetime of one payment run.
/// Match actual note bytes, including the undo row, never the target index alone.
pub fn payment_record_trace(node: &Node, cm: &[u8; 32], previous: Option<u64>) -> (Option<u64>, &'static str) {
    let matches = |note: &[u8]| note.get(..32) == Some(cm.as_slice());
    for (&addr, row) in &node.da_mem {
        if row.0.iter().any(|note| matches(note)) {
            return (Some(addr), "present");
        }
    }
    for (addr, revoked) in node.respend_journal.values() {
        if previous.is_none_or(|p| p == *addr) && revoked.iter().any(|(_, note)| matches(note)) {
            return (Some(*addr), "journalled");
        }
    }
    let state = match previous {
        None => "unseen",
        Some(addr) if node.da_mem.contains_key(&addr) => "row-retained",
        Some(_) => "row-absent",
    };
    (previous, state)
}

/// A receiver already has the first output when a parallel block reaches it.
/// Production still has to exclude that transaction, even with its bytes in the pool.
pub fn check_parallel_body_reconstruction(original: &crate::block::Block) {
    let mut peer = testnet_party_folding_at_tip();
    let tx = crate::block::decode_tx_body(&original.tx_bodies[0]).unwrap();
    let cm: [u8; 32] = tx.output_notes[..32].try_into().unwrap();
    let addr = 7_001;
    peer.record_note_payload_at(addr, &tx.output_notes, Some(crate::cover::fresh_cover_key()));
    peer.da_store_ordinal(addr, 71);
    assert!(peer.tx_notes_already_on_chain(&tx.output_notes));
    assert_eq!(peer.da_carriage_count(&cm), 1);
    let id = tx.id;
    peer.mempool.accept_pad(tx.clone()).unwrap();
    assert!(peer.block_spendable_note_blobs(&[id], &[]).0.is_empty(),
        "the producer must not re-lay the known note");
    let mut wire = crate::block::gossip_decode(&crate::block::gossip_encode(original)).unwrap();
    assert!(wire.output_notes.is_empty());
    let mut missing = wire.clone();
    missing.tx_bodies.remove(0);
    peer.rehydrate_block_body(&mut missing);
    assert!(missing.output_notes.is_empty(), "a pool replay cannot replace the carried transaction");
    let mut stale = tx.clone();
    stale.clock_ms += 1;
    let stale = postcard::to_allocvec(&stale).unwrap();
    assert!(peer.block_spendable_note_blobs(&[id], &[stale]).0.is_empty(),
        "an invalid statement cannot reuse an exact held note");
    let mut different = tx;
    different.output_notes[100] ^= 1;
    let changed = postcard::to_allocvec(&different).unwrap();
    assert!(peer.block_spendable_note_blobs(&[id], &[changed]).0.is_empty(),
        "same commitment with different bytes is not a held payload");
    peer.rehydrate_block_body(&mut wire);
    assert!(wire.output_notes == original.output_notes,
        "knowing a carried payment must not prevent reconstructing its block");
    assert_eq!(peer.da_carriage_count(&cm), 1, "reading a second envelope cannot credit its note");
    assert!(peer.block_spendable_note_blobs(&[id], &[]).0.is_empty());
    peer.da_mem.get_mut(&addr).unwrap().0[0][100] ^= 1;
    let first = &original.output_notes[..crate::cover::PQ_NOTE_BYTES];
    assert!(peer.tx_notes_already_on_chain(first));
    assert!(peer.block_spendable_note_blobs(&[id], &original.tx_bodies).0.is_empty(),
        "a valid statement cannot use a damaged local copy with the same commitment");
}

/// Runs from the wallet harness test in the outer crate.
pub fn check_payment_record_undo() {
    let mut node = Node::new(genesis_block()).unwrap();
    let block = genesis_block().id();
    let (addr, cm, other) = (91, [45u8; 32], [46u8; 32]);
    let inspect = |n: &Node| payment_record_trace(n, &cm, Some(addr)).1;
    assert_eq!(payment_record_trace(&node, &cm, None), (None, "unseen"));
    node.da_mem.insert(addr, (vec![cm.to_vec(), other.to_vec()], Vec::new(), false, [0; 32]));
    assert_eq!(payment_record_trace(&node, &cm, None), (Some(addr), "present"));
    assert_eq!(node.fold_strip_row(&block, addr, &std::collections::HashSet::from([cm])), 1);
    assert!(!node.holds_record_with_cm(&cm));
    assert_eq!(inspect(&node), "journalled");
    assert_eq!(payment_record_trace(&node, &other, Some(addr)).1, "present");
    assert_eq!(payment_record_trace(&node, &cm, Some(addr + 1)).1, "row-absent");
    node.respend_pop_journal(&block);
    assert!(node.holds_record_with_cm(&cm));
    assert_eq!(inspect(&node), "present");
    node.da_mem.get_mut(&addr).unwrap().0 = vec![other.to_vec(), vec![45; 31]];
    assert_eq!(inspect(&node), "row-retained");
    node.da_mem.remove(&addr);
    assert_eq!(inspect(&node), "row-absent");
}


/// G11b step B — the follow lane's work after an adopt, in process. The constant sync bundle installs the server's
/// FOLD ANCHOR (never the unfolded window above it: that window is LIVE_LANE_DEPTH × block wire, above the 16 MiB
/// frame), and the server's blocks above the anchor reach the joiner the way the runtime pages them right after the
/// adopt: a locator page (Bitcoin `getblocks` / Kaspa IBD above the pruning point) from the joiner's own selected
/// chain, each body through the same `ingest_block` door, oldest first, page after page until a page brings nothing.
/// CHAIN-PUBLISH-REVIEWED: a TEST harness's stand-in for the runtime's follow lane; the bodies are blocks the server's
/// chain already carries and each one passes the joiner's ordinary ingest door.
/// It first runs the runtime's own post-adopt step (node_runtime.rs, the adopt arm): DB-297 drops every orphan parked
/// against the DAG the adopt replaced (the next page re-lists a live one), then the adopted tip's parked children are
/// re-injected through the ingest door. MEASURED (g11b-three-20261023-0819.log): without it, four of the producer's
/// blocks parked before the re-anchor were re-served 256 times, each `AlreadyBuffered`, and the next block parked.
/// A page that grafts nothing is no progress: the loop ends there.
pub fn page_above_anchor(joiner: &mut Node, server: &Node) {
    // ⛔ A FIXTURE NEVER FALLS BEHIND THE CODE (2026-11-26): under the constant chain an adopter folds NOTHING until it has pulled its
    // canonical window from a peer, run by run, each record checked link by link back from the vouched end (A-F114 U2; the runtime's
    // `canon_fill_ask` lane, node_runtime.rs). This in-process follow lane did the block paging and not the pull, so every fixture
    // joiner sat with its fold returning 0 ("the canonical window is being pulled") and the joining pins of
    // canonical_record_fold_tests read a joiner that never folded (db265: 16 blocks the origin numbered, None on the joiner).
    // The pull is the runtime's own: the joiner's ask, the server's serve, the joiner's take, until the joiner asks for nothing.
    for _ in 0..256 {
        let Some(req) = joiner.canon_fill_ask() else { break };
        let ans = server.canon_page_serve(&req);
        if ans.len() <= 8 || !joiner.canon_page_take(&ans[8..]) {
            break; // the server holds no such run, or the page was refused: the joiner keeps asking as the runtime would
        }
    }
    let ts = server.dag().get(&server.selected_tip().expect("tip")).expect("header").header.timestamp + 500;
    let dropped = joiner.relay_drop_orphans_the_dag_cannot_attach();
    let tip = joiner.selected_tip().expect("the adopted tip");
    for b in joiner.take_orphans_waiting_on(&tip) {
        let _ = joiner.ingest_block(b, ts);
    }
    if dropped > 0 {
        eprintln!("[page-above-anchor] DB-297: the adopt dropped {dropped} orphan(s) parked against the replaced DAG");
    }
    for _ in 0..256 {
        let locator = joiner.batch_locator(None);
        let Some((page, _)) =
            server.whole_blocks_after_locator(&locator, 32, 1 << 20, &[], &joiner.batch_parked_ids(128))
        else {
            break;
        };
        let fresh: Vec<crate::block::Block> = page
            .into_iter()
            .filter(|b| joiner.dag().get(&b.id()).is_none() || joiner.holds_only_a_shell(&b.id()))
            .collect();
        if fresh.is_empty() {
            break;
        }
        let n = fresh.len();
        let mut refused: Vec<String> = Vec::new();
        for b in fresh {
            let id = b.id();
            match joiner.ingest_block(b, ts) {
                crate::relay::RelayOutcome::Added(_) | crate::relay::RelayOutcome::Duplicate(_) => {}
                other => refused.push(format!("{}: {other:?}", &id.to_hex()[..8])),
            }
        }
        eprintln!("[page-above-anchor] page {n} bod(ies), refused {}: {refused:?}", refused.len());
        if refused.len() == n {
            break;
        }
    }
    // THE WARM LANE, right after the adopt, as the runtime's pivot worker runs it (DB-290): a jumper holds the certified
    // band root and NO view, and its pivot is placeable only while a peer's band journal (reach = the lag cap) still
    // holds it. MEASURED (pin-db265-loop2-120829-20261023.log): run only at the fixture's end, 40 rounds later, the
    // origin's late fold reorg (69 records from ordinal 13) had carried its band past the joiner's pivot ("the pivot is
    // unknown to this node's band … older than its ring"; joiner pointer 1, origin floor 13 → 18), so the joiner never
    // warmed and folded 0 of 69 blocks — on every run whose tie-break made the joiner's blocks the selected chain.
    joiner.warm_if_viewless_for_test(server);
}

/// A real account owner for tests that CREDIT a note. The credit gates refuse an ownerless credit — a
/// note filed nowhere is undiscoverable money — so a test must supply one or it would pass for the wrong
/// reason: "rejected because no owner" instead of "rejected because the proof was bad".
pub fn test_owner() -> Vec<u8> {
    // DB-273 §19 L1: an owner is the credited note's OLI clue (one full-width clue), never a (bucket, ek) pair.
    vec![0x5au8; crate::peg_in_tx::OWNER_CLUE_MAX]
}

/// DB-273 §19 L1: the recipient a peg-in of deposit `dep` must name — the commitment to [`test_owner`]'s clue the
/// quorum signs (`peg::peg_in_recipient`). A fixture that names any other recipient is refused before any prove.
pub fn test_recipient(dep: &[u8; 32]) -> [u8; 32] {
    crate::peg::peg_in_recipient(dep, &test_owner(), &test_slot_tag(dep))
}

/// ⭐ MINT-CLAIM: the slot tag a fixture's mint of deposit `dep` carries (a canonical digest, one per deposit, so two
/// fixture mints never share a tag in the window) — what [`test_recipient`] commits to.
pub fn test_slot_tag(dep: &[u8; 32]) -> [u8; 32] {
    let w = |i: usize| u64::from(u32::from_le_bytes([dep[i], dep[i + 1], dep[i + 2], 0]));
    crate::spend_frontier::leaf_to_cm_bytes(usdm_decider::poseidon2_compress::lanes_of(&[0x5107, w(0), w(3), w(6), w(9), w(12), w(15), w(18)]))
}

/// The (bucket, ek) owner the UNBOND and YIELD-CLAIM doors still take: their statements and return entries move to
/// a clue in DB-273 §19 L2, and this fixture goes with them.
pub fn test_bucket_owner() -> ([u8; 32], Vec<u8>) {
    let (ek, _dk) = crate::pqkem::keypair();
    (crate::account_da::bucket_id(b"test-credit-owner"), ek)
}

/// DB-80: the mint-delta blind a test's requester draws once; the committed mint carrier and the
/// proposal/execute calls must agree on it exactly as a wallet and its custodian do.
/// CHAIN-PUBLISH-REVIEWED: a test-only constant (no state, no mutation) — the existing test call
/// sites that take it publish through `execute_peg_in`'s own pool object as they always did.
pub fn test_d_blind() -> crate::spend_frontier::Digest4 {
    usdm_decider::poseidon2_compress::lanes_of(&[0xdb80u64, 0x1, 0x2, 0x3])
}

/// A SECOND deposit's blind. DB-123 makes the reserve address a function of the mint blind, so a fixture
/// with two deposits needs two blinds — one address each (DB-93: one mint per reserve address).
pub fn test_d_blind2() -> crate::spend_frontier::Digest4 {
    usdm_decider::poseidon2_compress::lanes_of(&[0xdb80u64, 0x1, 0x2, 0x4])
}

/// §BR-2: a test deposit's DEPOSITOR key — the wallet's per-deposit key, derived here from the deposit's blind so every
/// fixture with one blind names one depositor (the wallet derives it from its 24 words).
pub fn test_depositor_secret(d_blind: &crate::spend_frontier::Digest4) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("MUSD/test/depositor/v1");
    h.update(&crate::spend_frontier::digest_to_lane_bytes(d_blind));
    *h.finalize().as_bytes()
}
pub fn test_depositor_x(d_blind: &crate::spend_frontier::Digest4) -> [u8; 32] {
    crate::btc_tx::xonly_pubkey(&test_depositor_secret(d_blind)).expect("a hash is a key") // CLASSICAL-CRYPTO-EXEMPT: the test depositor's Bitcoin key (bridge endpoint)
}

/// §BR-2: FUND A TEST DEPOSIT the way a wallet does — the confirmed coin (the test oracle, as the watcher would see it)
/// and the depositor's sweep authorization over it, staged on the EXECUTOR `n` exactly as a wallet's sealed request
/// stages it (`custodian_act_on_request`). Every custodian then verifies it for real at its attest door.
pub fn fund_test_deposit(n: &mut Node, reserve: &str, d_blind: &crate::spend_frontier::Digest4, sats: u64) {
    crate::btc_watch::inject_confirmed_for_test(reserve, sats);
    let coin = crate::btc_watch::injected_coin_for_test(reserve);
    let auth = test_sweep_auth(n, reserve, d_blind, coin.txid, coin.vout, coin.value_sats, crate::btc_tx::DEPOSIT_SWEEP_FEE_MIN_SATS);
    n.stage_deposit_sweep(reserve, auth);
}

/// §BR-2: the depositor's sweep authorization a wallet signs over (`txid:vout`, `value`, `fee`) at `reserve` — the test
/// depositor's key for `d_blind`, under the custody leaf that derives the address on `n`.
pub fn test_sweep_auth(
    n: &Node,
    reserve: &str,
    d_blind: &crate::spend_frontier::Digest4,
    txid: [u8; 32],
    vout: u32,
    value_sats: u64,
    fee_sats: u64,
) -> crate::peg_attest::SweepAuth {
    let d = test_depositor_x(d_blind);
    let leaf = n.deposit_leaf_for(reserve, d_blind, &d).expect("the reserve is this node's co-signed deposit address");
    let nonce = crate::spend_frontier::digest_to_lane_bytes(d_blind);
    let out = crate::btc_tx::deposit_output(&leaf, &d, &nonce).expect("a deposit output");
    let (tx, _) = crate::btc_tx::deposit_sweep_payout(&out, &leaf, &nonce, txid, vout, value_sats, fee_sats).expect("the sweep builds");
    let m = crate::btc_tx::deposit_sweep_sighash(&tx, &out).expect("the sweep's sighash");
    let sig = crate::btc_tx::sign_sighash(&test_depositor_secret(d_blind), &m, &[9u8; 32]).expect("sign"); // CLASSICAL-CRYPTO-EXEMPT: the test depositor's BIP-340 sweep signature (bridge endpoint)
    crate::peg_attest::SweepAuth { depositor_x: d, txid, vout, value_sats, fee_sats, sig }
}

/// DB-123: the reserve address THIS node derives for a blind under its live custody leaf — the only
/// address a custodian will attest a deposit at, so it is the one a fixture deposits to.
pub fn reserve_for(n: &Node, d_blind: &crate::spend_frontier::Digest4) -> String {
    // The refusal names the bonded set it read, so a fixture that seats no custodian says which half is missing — and, since a
    // custody point registers only when the fold applies the seat (`apply_membership_seat`), the fold's own wait reason.
    // MEASURED (lane eco 2026-12-06, DD-SEAT-FOLD): 13 node::pins seated through dd_seat panicked here at "registered point 0
    // … fold tip None" with nothing saying which fold wait held it; the next run names it.
    match n.reserve_addresses_for_blind(d_blind, Some(&test_depositor_x(d_blind))).0 {
        Some(a) => a,
        None => panic!(
            "the bonded set derives a reserve address — seated {}, custody-weighted with a registered point {}, \
             custody leaf members {}, fold tip {:?}, the fold waits: {:?} on {:?}, unfolded blocks {}",
            n.validators.len(),
            n.validators.bonded_custody_weighted().len(),
            n.custody_members_current().len(),
            n.fold_chain_tip,
            n.fold_wait_why,
            n.fold_wait_on,
            n.unfolded_blocks.len()
        ),
    }
}

/// TEST-ONLY: make a HAND-BUILT fixture header honest about the work it claims.
///
/// A fixture that types `work: 5` onto a header it never ground is claiming a grind it did not
/// do. That used to be invisible, because the #29 adopt asked no block whether it was mined; as
/// of 2026-09-07 it does (`Node::bundle_blocks_admitted`), so a fixture must either claim no work
/// or actually pay for it. This pays for it, with the SAME loop the production miner runs
/// (`PowMiner::mine`): bump the nonce until `hash_meets_target` accepts the header's own claimed
/// figure. At the DAA floor that is a handful of Poseidon2 hashes.
///
/// Call it BEFORE taking the block's `id()` — grinding changes the nonce, hence the id.
/// The hasher is epoch-seeded from the network constant, so any `PowMiner` produces the same
/// digests as the node the fixture will hand the block to.
pub fn grind_fixture_header(header: &mut BlockHeader) {
    let m = crate::pow::PowMiner::new().expect("the PoUW epoch hasher builds");
    while !crate::pow::hash_meets_target(&m.hasher().hash(&header.preimage()), header.work) {
        header.nonce = header.nonce.wrapping_add(1);
    }
}

/// ⭐⭐⭐ MINE A FIXTURE BLOCK — the grind AND the non-outsourceable witness.
///
/// ⛔ [`grind_fixture_header`] grinds the nonce and NOTHING ELSE, so a block it prepares carries
/// `pow_proof: Vec::new()` — it satisfies "this header was ground to its own declared target" and
/// says nothing about whether anyone mined it. That was the whole of the non-gossip doors' work
/// check until 2026-09-13, and the door audit's R1 pin ground an admissible anchor in SEVEN hashes
/// with no witness at all, then had it installed at `blue_work = u128::MAX`.
///
/// Now that `header_door_admits` asks for the witness, a fixture that only grinds is testing a
/// block PRODUCTION CANNOT PRODUCE: a real DSYNC anchor is a mined block off a chain that is ahead,
/// and it has a proof. ⭐ A fixture that cannot exist on the live chain proves nothing about the
/// live chain — and here it would have quietly asserted that an unmined anchor is adoptable.
pub fn mine_fixture_block(block: &mut Block) {
    let m = crate::pow::PowMiner::new().expect("the PoUW epoch hasher builds");
    block.pow_proof = m.mine(&mut block.header).expect("the fixture block mines");
}

pub fn genesis_block() -> Block {
    Block {
        cover_key: None,
        wide_objects: Vec::new(),
        tx_bodies: Vec::new(),
        agg_tables: Vec::new(),
        solstice_object_items: Vec::new(),
        solstice_payouts: Vec::new(),
        pair_notes: Vec::new(),
        note_commitments: Vec::new(),
        header: BlockHeader {
        note_commitments_root: crate::hash::Hash32::hash(&[]),
            nullifier_tags_root: crate::hash::Hash32::hash(&[]),
            output_notes_root: crate::hash::Hash32::hash(&[]),
            // P4'a fixture: this block ships no locator tags and no account targets, so both sidecar
            // commitments are the empty-payload hash the verifier re-derives.
            oli_tags_root: crate::block::da_sidecar_root_of(&[]),
            // ⭐ §BA — no credit set here, so the DERIVED empty sidecar root, never a magic constant.
            credit_set_root: crate::block::da_sidecar_root_of(&[]),
            transitions_root: crate::block::empty_transitions_root(),
            cover_seed_commit: crate::hash::Hash32::ZERO,
            member_ring_commit: crate::hash::Hash32::ZERO,
            solstice_root: crate::hash::Hash32::ZERO,
            solstice_pay: 0,
            solstice_objects: crate::hash::Hash32::ZERO,
            solstice_ledger_bind: 0,
            pair_notes_root: crate::hash::Hash32::ZERO,
            solstice_part_ios: Vec::new(),
            solstice_part_ledger_ios: Vec::new(),
            solstice_parts_root: Hash32::ZERO,
            solstice_sidecars_root: Hash32::ZERO,
            solstice_parts: 0,
            solstice_ledger_tree_io: Hash32::ZERO,
            solstice_part_da_roots: Vec::new(),
            solstice_part_bodies: Vec::new(),
            solstice_spacing_ms: 0,
            solstice_part_sidecars: Vec::new(),
            solstice_part_counts: Vec::new(),
            solstice_held: 0,
            account_targets_root: crate::block::da_sidecar_root_of(&[]),
            bond_set_root: crate::block::da_sidecar_root_of(&[]),
            dir_set_root: crate::block::da_sidecar_root_of(&[]),
            letter_set_root: crate::block::da_sidecar_root_of(&[]),
            tag_evidence_root: crate::block::da_sidecar_root_of(&[]),
            level_root: crate::hash::Hash32::ZERO, fold_ordinal: 0, fold_commit: crate::hash::Hash32::ZERO, band_ordinal: 0, band_commit: crate::hash::Hash32::ZERO,
            version: 1,
            parents: vec![],
            timestamp: 0,
            nonce: 0,
            work: crate::miner::BOOTSTRAP_WORK,
            pow_bind: Hash32::ZERO,
            tx_merkle_root: Hash32::ZERO,
            frontier_root: Hash32::ZERO,
            nullifier_root: Hash32::ZERO,
            sparse_root: crate::hash::Hash32::ZERO,
            chain_acc: [0u8; 16],
            miner_commitment: Hash32::ZERO,
            account_root: Hash32::ZERO,
        },
        tx_ids: vec![],
        pow_proof: Vec::new(),
        output_notes: Vec::new(),
        oli_tags: Vec::new(),
        account_targets: Vec::new(),
        bond_set: Vec::new(),
        // ⭐ §BA — no staged credit rides this construction, so it justifies nothing and carries nothing.
        credit_set: Vec::new(),
        dir_set: Vec::new(),
        letter_set: Vec::new(),
        tag_evidence: Vec::new(),
        note_transition: None,
        cover_transition: None,
        member_transition: None,
        nullifier_proof: crate::block::NfBlockProof::default(),
        da_bundle: Vec::new(),
        da_fronts: Vec::new(),
        held_parts: Vec::new(),
        part_paths: Vec::new(),
        part_ties: Vec::new(),
        solstice_ledgers: Vec::new(),
    }
}

/// A testnet party that folds at its tip — the shape the scenario engines and the replayed-credit pin use:
/// the genesis-derived open-mint allowance of the testnet prefix admits the fixture's credit objects
/// (`carry_notes_in_a_block_for_test`), and a carried note enters the unspent tree at ingest.
pub fn testnet_party_folding_at_tip() -> Node {
    testnet_party_with_fold_depth(0)
}

/// A testnet-identity party whose record fold trails the tip by `depth` blocks (production: `RECORD_FOLD_DEPTH_DEFAULT`).
pub fn testnet_party_with_fold_depth(depth: u64) -> Node {
    let mut p = crate::params::ChainParams::default();
    p.record_fold_depth = depth;
    testnet_party_with_params(p)
}

/// A-F331. Keep the public in-memory bodies intact. The background writer
/// needs just one owner of each skipped vector, in the serialized sidecar.
#[test]
fn autosave_keeps_an_immutable_view_without_cloning_the_live_proof() {
    let mut n = testnet_party_with_fold_depth(8);
    let b = n.produce(5_000, Hash32::hash(b"capture"), Hash32::hash(b"miner")).unwrap();
    let id = b.id();
    let held = n.unfolded_blocks.iter_mut().find(|x| x.id() == id).unwrap();
    let mut fixture = held.block().clone();
    fixture.pow_proof = vec![0x2a; 100_000];
    fixture.agg_tables = vec![vec![11; 4096]];
    *held = fixture.into();
    let ptr = held.pow_proof.as_ptr();
    // Calibration against the owning projection, which still uses the
    // old deep clone. Both allocations must live during the comparison.
    let owned = n.checkpoint_carry();
    let (old, _, _) = owned.unfolded.iter().find(|(x, _, _)| x.id() == id).unwrap();
    let old_shared = old.pow_proof.as_ptr() == ptr;
    eprintln!("owning projection shares {} proof bytes = {old_shared}", old.pow_proof.len());
    assert!(!old_shared);
    let snap = n.snapshot_for_autosave().unwrap();
    let bytes = crate::persist::encode_checkpoint(&snap, None).unwrap();
    let (captured, _, _) = snap.fold_carry.unfolded.iter().find(|(x, _, _)| x.id() == id).unwrap();
    let shared = captured.pow_proof.as_ptr() == ptr;
    assert!(postcard::to_allocvec(&snap.fold_carry).unwrap() == postcard::to_allocvec(&owned).unwrap());
    let held = n.unfolded_blocks.iter_mut().find(|x| x.id() == id).unwrap();
    held.set_output_notes(vec![23; 1153]);
    held.set_agg_tables(vec![vec![29; 4096]]);
    assert_eq!(held.id(), id);
    assert_ne!(held.output_notes, captured.output_notes);
    assert!(bytes == crate::persist::encode_checkpoint(&snap, None).unwrap());
    let decoded = crate::chain_object::decode_exact::<crate::persist::NodeSnapshot>(&bytes).unwrap();
    let side = decoded.fold_carry.sidecars.iter().find(|row| row.0 == id.0).unwrap();
    assert_eq!(side.4, vec![vec![11; 4096]]);
    eprintln!("shared immutable proof of {} bytes = {shared}", captured.pow_proof.len());
    assert!(shared);
}

#[test]
fn autosave_owns_each_payload_once_and_matches_the_public_snapshot() {
    let mut node = testnet_party_with_fold_depth(8);
    let b = node.produce(5_000, Hash32::hash(b"carry"), Hash32::hash(b"producer")).unwrap();
    let id = b.id();
    let slot = node.unfolded_blocks.iter_mut().find(|x| x.id() == id).expect("tip above the fold");
    // Synthetic lengths exercise ownership and framing only. No block with
    // these synthetic columns is passed to the chain.
    let mut body = slot.block().clone();
    body.cover_key = Some([7; 32]);
    body.wide_objects = vec![vec![], vec![8; 8192]];
    body.tx_bodies = vec![vec![9; 16384]];
    body.agg_tables = vec![vec![10; 295000]];
    *slot = body.into();

    let mut old_served = node.unfolded_carry();
    assert!(old_served.unfolded.iter().any(|(x, _, _)| x.id() == id));
    old_served.unfolded.clear();
    old_served.sidecars.clear();
    let served = node.served_carry();
    assert_eq!(served.digest(), old_served.digest());
    assert!(postcard::to_allocvec(&served).unwrap() == postcard::to_allocvec(&old_served).unwrap());

    let saved = node.snapshot_for_autosave().expect("autosave captures the block");
    let bytes = crate::persist::encode_checkpoint(&saved, None).unwrap();
    let snap = node.export_snapshot().unwrap();
    assert!(bytes == crate::persist::encode_checkpoint(&snap, None).unwrap());
    let reopened = crate::chain_object::decode_exact::<crate::persist::NodeSnapshot>(&bytes).unwrap();
    let packed = &reopened.fold_carry;
    assert_eq!(packed.digest(), snap.fold_carry.digest());
    assert!(reopened.fold_carry.sidecars == snap.fold_carry.sidecars);
    assert!(crate::chain_object::decode_exact::<crate::persist::NodeSnapshot>(&bytes[..bytes.len() - 1]).is_none());
    let payload = |c: &crate::sync::FoldCarry| {
        let (x, _, _) = c.unfolded.iter().find(|(x, _, _)| x.id() == id).unwrap();
        x.wide_objects.iter().chain(&x.tx_bodies).chain(&x.agg_tables).map(Vec::len).sum::<usize>()
    };
    let (_, key, wide, txs, tables) = saved.fold_carry.sidecars.iter().find(|s| s.0 == id.0).unwrap();
    let live = node.unfolded_blocks.iter().find(|x| x.id() == id).unwrap();
    // The background writer's only independent column storage is its
    // sidecar. Every retained byte in its body aliases the live block.
    let retained = &saved.fold_carry.unfolded.iter().find(|(x, _, _)| x.id() == id).unwrap().0;
    assert!(std::ptr::eq(live.block(), retained.block()));
    assert!(saved.fold_carry.sidecars == packed.sidecars);
    assert!(key == &live.cover_key && wide == &live.wide_objects && txs == &live.tx_bodies && tables == &live.agg_tables);
    eprintln!("checkpoint {} bytes, public body {} bytes, autosave body {} bytes outside sidecars",
        bytes.len(), payload(&snap.fold_carry), payload(&packed));
    assert_eq!(payload(&snap.fold_carry), 319_576);
    assert_eq!(payload(&packed), 0);
}

#[test]
fn autosave_preserves_the_fork_and_serving_omits_only_the_paged_bodies() {
    let mut n = testnet_party_with_fold_depth(8);
    let mut peer = testnet_party_with_fold_depth(8);
    let mine = |node: &mut Node, t, name: &[u8]| node.produce(t, Hash32::hash(name), Hash32::hash(b"carry-miner")).unwrap();
    let first = mine(&mut n, 5000, b"left");
    let tip = mine(&mut n, 6000, b"tip");
    let sibling = mine(&mut peer, 5007, b"right");
    let right = sibling.id();
    assert!(matches!(n.ingest_block(sibling, 12000), RelayOutcome::Added(_)));
    assert_eq!(n.selected_tip(), Some(tip.id()));
    let public = n.unfolded_carry();
    let mut ids = vec![first.id(), right];
    ids.sort();
    ids.push(tip.id());
    assert_eq!(public.unfolded.iter().map(|(b, _, _)| b.id()).collect::<Vec<_>>(), ids);
    let side = public.unfolded.iter().find(|(b, _, _)| b.id() == right).unwrap();
    assert!(side.0.pow_proof.is_empty());
    let mut reference = public;
    reference.unfolded.clear();
    reference.sidecars.clear();
    let served = n.served_carry();
    assert!(postcard::to_allocvec(&served).unwrap() == postcard::to_allocvec(&reference).unwrap());
    let saved = n.snapshot_for_autosave().unwrap();
    let bytes = crate::persist::encode_checkpoint(&saved, None).unwrap();
    let reopened = crate::chain_object::decode_exact::<crate::persist::NodeSnapshot>(&bytes).unwrap();
    assert_eq!(reopened.fold_carry.unfolded.iter().map(|(b, _, _)| b.id()).collect::<Vec<_>>(), ids);
    assert!(postcard::to_allocvec(&reopened.fold_carry).unwrap() == postcard::to_allocvec(&n.checkpoint_carry()).unwrap());
    let mut resumed = testnet_party_with_fold_depth(8);
    assert!(resumed.restore_snapshot(reopened));
    assert_eq!(resumed.selected_tip(), Some(tip.id()));
    for id in ids {
        assert!(resumed.dag().get(&id).is_some());
    }
}

/// A testnet-identity party on caller-chosen params (the network identity fields are overwritten).
pub fn testnet_party_with_params(mut p: crate::params::ChainParams) -> Node {
    p.genesis_parity_commit = crate::params::network_genesis_prefix("testnet");
    p.net_prefix_len = p.genesis_parity_commit.len();
    let g = crate::block::Block {
        cover_key: None,
        wide_objects: Vec::new(),
        tx_bodies: Vec::new(),
        agg_tables: Vec::new(),
        solstice_object_items: Vec::new(),
        solstice_payouts: Vec::new(),
        pair_notes: Vec::new(),
        note_commitments: Vec::new(),
        header: crate::block::genesis_header_for_network(&p.genesis_parity_commit),
        tx_ids: vec![],
        pow_proof: Vec::new(),
        output_notes: Vec::new(),
        oli_tags: Vec::new(),
        account_targets: Vec::new(),
        bond_set: Vec::new(),
        credit_set: Vec::new(),
        dir_set: Vec::new(),
        letter_set: Vec::new(),
        tag_evidence: Vec::new(),
        note_transition: None,
        nullifier_proof: crate::block::NfBlockProof::default(),
        cover_transition: None,
        member_transition: None,
        da_bundle: Vec::new(),
        da_fronts: Vec::new(),
        held_parts: Vec::new(),
        part_paths: Vec::new(),
        part_ties: Vec::new(),
        solstice_ledgers: Vec::new(),
    };
    let mut n = Node::with_params(g, p).expect("a testnet party builds");
    n
}

/// ⛔ DB-358 (1) fixture: a spend may consume only a FOLDED record, so a pin that spends a note it just created
/// must first let the fold pass that note's block, exactly as a wallet waits for it. The producer lays
/// `record_fold_depth + 2` idle chain blocks, each `step_ms` after `ts0`, and every peer grafts each one.
/// ONE helper, so every fixture waits the same way. It returns the last timestamp used.
pub fn produce_past_the_fold(producer: &mut Node, peers: &mut [&mut Node], ts0: u64, step_ms: u64) -> u64 {
    let mut ts = ts0;
    for _ in 0..producer.relay.dag().record_fold_depth() + 2 {
        ts += step_ms;
        let b = producer
            .produce(ts, Hash32::hash(b"db358-fold-wait-fr"), Hash32::hash(b"db358-fold-wait-mc"))
            .expect("an idle block produces");
        for p in peers.iter_mut() {
            let _ = p.ingest_block(b.clone(), ts);
        }
    }
    ts
}

/// G11b fixture: `produce_past_the_fold` that KEEPS the blocks it lays — a joiner adopts the server's FOLD ANCHOR (Kaspa's
/// pruning point) and takes the blocks above it from the follow-page lane, which a pin models by ingesting these.
pub fn produce_past_the_fold_keeping(producer: &mut Node, ts0: u64, step_ms: u64) -> (u64, Vec<Block>) {
    let mut ts = ts0;
    let mut kept = Vec::new();
    for _ in 0..producer.relay.dag().record_fold_depth() + 2 {
        ts += step_ms;
        kept.push(
            producer
                .produce(ts, Hash32::hash(b"db358-fold-wait-fr"), Hash32::hash(b"db358-fold-wait-mc"))
                .expect("an idle block produces"),
        );
    }
    (ts, kept)
}

/// G11b fixture: hand a joiner the server's blocks above the adopted anchor (the follow-page lane's bodies), in order.
pub fn follow_pages_for_test(joiner: &mut Node, blocks: &[Block], ts: u64) {
    for b in blocks {
        if joiner.dag().get(&b.id()).is_none() {
            let _ = joiner.ingest_block(b.clone(), ts);
        }
    }
}

/// A CANONICAL nullifier digest for tests — `cover_nullifier_det(blake3(label), 0)`, which decodes
/// injectively under `cm_bytes_to_root` (the pool door and the template keep loop both require this).
/// Tests that pool a grind_tx with a nullifier MUST use this, not `Hash32::hash` (blake3 ≠ canonical).
pub fn canon_nf_for_test(label: &[u8]) -> Hash32 {
    Hash32(crate::cover::cover_nullifier_det(Hash32::hash(label).as_bytes(), 0))
}

pub fn grind_tx(blob: &[u8], weight: u32, nfs: Vec<Hash32>, need: u32) -> PqTx {
    let id = PqTx::content_id(blob);
    let mut s = 0u64;
    loop {
        let tx = PqTx { fee_cm: [0u8; 32],
            clock_ms: 0,
            note_clues: Vec::new(),
            account_targets: Vec::new(),
            id,
            blob: blob.to_vec(),
            weight,
            nullifiers: nfs.clone(),
            pow_stamp: s,
            output_notes: Vec::new(),
            stake_notes: Vec::new(),
            bond_notes: Vec::new(),
            nullifier_witnesses: Vec::new(),
            nullifier_absence: Vec::new(),
            membership_carrier: Vec::new(),
            membership_leaf_commit: [0u8; 32],
            membership_tip: Vec::new(),
            membership_folded_through: 0,
            // §18: the carrier the fixture list was proven with (`test_tag_list_registered`), so the producer states the spend
            spend_or_decoy: crate::note_transition::test_cover_carrier_for(&nfs).unwrap_or_default(),
            member_carrier: Vec::new(),
            member_tuple: Vec::new(),
            pair_notes: Vec::new(),
        };
        if tx.stamp_work() >= need {
            return tx;
        }
        s += 1;
    }
}

/// TEST — ONE HONEST SPEND a producer can pool (`ingest_tx_unverified`) and lay: a real validity carrier
/// (`prove_wallet_spend`), its two output notes, and its tag list. The block it rides carries a note transition that
/// STATES its nullifier and claim tag, so its fold step admits them (DB-367: a step admits only justified tags — a block
/// of fill alone admits nothing). `seed` keeps spends distinct across a test.
/// ⭐ DB-223 Q7: FUNDED first — the input note rides a block `node` lays and folds (`fund_inputs_for_test`), and the
/// spend carries its member leg; a spend of a note that was never received is exactly what Q7 refuses.
pub fn honest_spend_tx_for_test(node: &mut Node, peers: &mut [&mut Node], seed: u64) -> PqTx {
    honest_spend_tx_with_values_for_test(node, peers, seed, 999_999_000, 1_000)
}

/// §22 — a sealed credit set for a FIXTURE block, under the key the doors will open it with (`credit_seal_key` of the
/// block's own header and cover key): what `credit_set_encode` used to hand a rogue-block or door pin.
pub fn sealed_credit_set(blk: &Block, objects: &[Vec<u8>]) -> Vec<u8> {
    let key = crate::block::credit_seal_key(&blk.header, blk.cover_key.as_ref())
        .expect("a fixture block carries its cover key (a produced block always does)");
    crate::block::credit_set_seal(objects, &key).expect("the fixture's objects fit the sealed width")
}

/// §22b — the same, split the way the producer splits: the sealed bytes AND the wide objects that go beside the body.
pub fn sealed_credit_parts(blk: &Block, objects: &[Vec<u8>]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let key = crate::block::credit_seal_key(&blk.header, blk.cover_key.as_ref())
        .expect("a fixture block carries its cover key (a produced block always does)");
    crate::block::seal_carriages(objects, &key).expect("the fixture's frames fit the sealed width")
}

/// [`honest_spend_tx_for_test`] with the two output VALUES chosen by the caller (`out0 + out1` funds the input), so a
/// shape census can weigh two spends that differ only in amount.
pub fn honest_spend_tx_with_values_for_test(
    node: &mut Node,
    peers: &mut [&mut Node],
    seed: u64,
    out0_value: u64,
    out1_value: u64,
) -> PqTx {
    spend_tx_paying_fee_for_test(node, peers, seed, out0_value, out1_value, usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC)
}

/// §BR-14 — [`honest_spend_tx_with_values_for_test`] paying `fee` (the funded input is `out0 + out1 + fee`): the honest
/// spend pays the protocol fee; a tamper pin passes any other fee and every door must refuse the carrier.
pub fn spend_tx_paying_fee_for_test(
    node: &mut Node,
    peers: &mut [&mut Node],
    seed: u64,
    out0_value: u64,
    out1_value: u64,
    fee: u64,
) -> PqTx {
    use usdm_decider::poseidon2_compress::lanes_of;
    let b32 = crate::spend_frontier::leaf_to_cm_bytes;
    let w = usdm_decider::whir_rec_block::SpendValidityWitness {
        value_in: out0_value + out1_value + fee,
        owner: usdm_decider::whir_rec_block::NoteOwner::from_test_key(lanes_of(&[0x5eed, seed, 1, 1])),
        value_out: out0_value + out1_value,
        fee, // §BR-14: the protocol fee for an honest spend
        lc_blind: lanes_of(&[0x5eed, seed, 2, 2]),
        out0_value,
        out0_opening: lanes_of(&[0x5eed, seed, 3, 3]),
        out1_value,
        out1_opening: lanes_of(&[0x5eed, seed, 4, 4]),
    };
    // A production wallet files a locator clue for BOTH outputs (wallet lib.rs `note_clues_hex`) and proves its carrier
    // under that filing's D; an unfiled spend cannot ride a ledger block (`uniform_ledger_filing`).
    let clues: [Vec<u8>; 2] = [0u8, 1].map(|j| format!("honest-spend-clue-{seed}-{j}").into_bytes());
    let (blob, cms, nf, lc, _d) =
        crate::note_transition::prove_filed_spend(&w, [Some(crate::oli::index_key(&clues[0])), Some(crate::oli::index_key(&clues[1]))])
            .expect("an honest validity proof");
    let mut records: Vec<([u8; 32], Vec<u8>)> = vec![(b32(cms[0]), clues[0].clone()), (b32(cms[1]), clues[1].clone())];
    records.sort();
    let note_clues = Node::encode_note_clue_records(&records);
    let mut notes = Vec::with_capacity(2 * crate::cover::PQ_NOTE_BYTES);
    for c in cms {
        let mut n = vec![0u8; crate::cover::PQ_NOTE_BYTES];
        n[..32].copy_from_slice(&b32(c));
        notes.extend_from_slice(&n);
    }
    let tags = crate::note_transition::test_spend_tag_list(nf, &w, &format!("honest-spend-{seed}"));
    let mut tx = grind_tx(&blob, blob.len() as u32, tags, node.mempool().required_stamp_bits());
    tx.output_notes = notes;
    tx.note_clues = note_clues;
    tx.membership_leaf_commit = b32(lc);
    // DB-223 Q7: fund the input on this node's chain (a block just after its tip), then attach the spend's member leg.
    let tip_ts = match node.selected_tip().and_then(|t| node.relay.dag().get(&t).map(|n| n.header.timestamp)) {
        Some(t) => t,
        None => 0,
    };
    let funded = fund_inputs_for_test(node, peers, &[&w], tip_ts + 1);
    // A node whose record fold trails the tip lays its fold depth of blocks more, so the funding record is FOLDED
    // (a spend names only canonical state, DB-358) before the member leg is built; every peer grafts them too.
    for i in 0..node.params().record_fold_depth {
        let mut tag = seed.to_le_bytes().to_vec();
        tag.extend_from_slice(&i.to_le_bytes());
        if let Some(blk) = node.produce(tip_ts + 2 + i, Hash32::hash(&tag), Hash32::hash(b"honest-spend-fold")) {
            for p in peers.iter_mut() {
                let _ = p.ingest_block(blk.clone(), tip_ts + 3 + i);
            }
        }
    }
    let _ = node.fold_canonical_records();
    attach_member_leg_for_test(node, &mut tx, &funded[0], &w, nf, &cms);
    // THE COVER CARRIER — the production wallet's constant-width shape. Without `spend_or_decoy`
    // the block producer's `pending_cover_for` skips this tx and the block carries no
    // `cover_transition`, so the observer pin cannot weigh that field. The stamp (`stamp_work`)
    // hashes `id || pow_stamp || network_id` — it does NOT depend on `nullifiers`, so replacing
    // the tag list after the grind is safe.
    {
        use usdm_decider::nf_sparse_air::{cover_tags_in_bucket, prove_spend_or_decoy_bytes, TagWitness};
        let leaf = usdm_decider::whir_rec_block::spend_input_leaf(&w)
            .expect("a well-formed witness has an input leaf");
        let tag1 = usdm_decider::whir_rec_block::spend_tag1(&w);
        let tx_secret = *Hash32::hash(
            &[b"MONEROUSD-TEST-WALLET-TX-SECRET-v1".as_slice(), tx.id.as_bytes()].concat(),
        )
        .as_bytes();
        let bound = crate::spend_frontier::note_leaf_of(&tx_secret);
        let prod_tags = cover_tags_in_bucket(&[nf, tag1], bound, crate::cover::TX_FIXED_NULLIFIER_COUNT); // ⭐ V3 piece 1b
        let (claim_key, claim_leaf) = usdm_decider::slot_ledger::slot_claim_preimage(w.lc_blind, 0);
        let mut wit: Vec<TagWitness> = vec![
            TagWitness::RealSpend { key: w.owner.nk, leaf },
            TagWitness::RealSpend { key: claim_key, leaf: claim_leaf },
        ];
        while wit.len() < prod_tags.len() {
            wit.push(TagWitness::Decoy);
        }
        tx.spend_or_decoy = prove_spend_or_decoy_bytes(bound, &prod_tags, &wit)
            .expect("an honest spend_or_decoy proof");
        tx.nullifiers = prod_tags.iter().map(|t| Hash32(b32(*t))).collect();
    }
    tx
}

/// TEST — ⭐ DB-223 Q7: put the INPUT notes of witnesses `ws` on chain the way production does — ONE block `a` lays,
/// each note under a real `BridgeCredit` justification (`carry_notes_in_a_block_for_test`), which every node in
/// `peers` grafts and folds. Since Q7 a spend proves its input EXISTS, so a fixture spending a note that was never
/// received is exactly the hole the rule closes; this is the funding such a fixture was missing. Returns each
/// input's commitment, in `ws` order.
pub fn fund_inputs_for_test(
    a: &mut Node,
    peers: &mut [&mut Node],
    ws: &[&usdm_decider::whir_rec_block::SpendValidityWitness],
    ts: u64,
) -> Vec<[u8; 32]> {
    let mut payload = Vec::with_capacity(ws.len() * crate::cover::PQ_NOTE_BYTES);
    let mut cms = Vec::with_capacity(ws.len());
    for w in ws {
        let (note, cm) = note_of_witness_for_test(w);
        payload.extend_from_slice(&note);
        cms.push(cm);
    }
    let (blk, _seq) = a.carry_notes_in_a_block_for_test(ts, &payload);
    let _ = a.fold_canonical_records();
    for p in peers.iter_mut() {
        assert!(
            matches!(p.ingest_block(blk.clone(), ts + 1), RelayOutcome::Added(_)),
            "PRECONDITION: a peer grafts the funding block"
        );
        let _ = p.fold_canonical_records();
    }
    cms
}

/// TEST — ⭐ DB-223 Q7: attach to `tx` (a spend of witness `w`, proven as nullifier `nf` into outputs `cms`) the member
/// leg its spender builds for input `cm` from `node`'s own public stream (`Node::member_leg_for_test`), under the
/// SAME blinding the validity carrier was proven with — what a wallet attaches to every spend since Q7.
pub fn attach_member_leg_for_test(
    node: &Node,
    tx: &mut PqTx,
    cm: &[u8; 32],
    w: &usdm_decider::whir_rec_block::SpendValidityWitness,
    nf: crate::spend_frontier::Digest4,
    cms: &[crate::spend_frontier::Digest4; 2],
) {
    let b32 = crate::spend_frontier::leaf_to_cm_bytes;
    let (carrier, tuple) = node
        .member_leg_for_test(cm, nf, w.lc_blind, &b32(cms[0]), &b32(cms[1]))
        .expect("PRECONDITION: the funded input's member leg builds from the node's own stream");
    tx.member_carrier = carrier;
    tx.member_tuple.clear();
    crate::member_transition::write_tuple(&tuple, &mut tx.member_tuple);
}

/// TEST — the note payload a witness's input leaf names (`spend_input_leaf`), and its commitment: the note a test
/// carries in a block, so a later bond over the same witness spends a note the chain holds.
pub fn note_of_witness_for_test(w: &usdm_decider::whir_rec_block::SpendValidityWitness) -> (Vec<u8>, [u8; 32]) {
    let leaf = usdm_decider::whir_rec_block::spend_input_leaf(w).expect("a well-formed witness states its leaf");
    let cm = crate::spend_frontier::leaf_to_cm_bytes(leaf);
    let mut note = vec![0u8; crate::cover::PQ_NOTE_BYTES];
    // O1-INFINITY-REVIEWED: one fixed-width (`PQ_NOTE_BYTES`) in-memory note returned to a test; nothing is persisted.
    note[..32].copy_from_slice(&cm);
    (note, cm)
}

/// TEST — the ONE-STEP membership carrier and tip for note `cm` (leaf `leaf`) that `node` holds in a FOLDED record — the
/// wallet's builder in node form: the decider's member step over the record's in-block copath, bound to `binder` (the
/// spend's own nullifier) and `blind` (its `lc_blind`), and the tip `start ‖ prev ‖ root ‖ acc ‖ record addr`.
pub fn one_step_membership_for_test(
    node: &Node,
    cm: &[u8; 32],
    leaf: crate::spend_frontier::Digest4,
    binder: crate::spend_frontier::Digest4,
    blind: crate::spend_frontier::Digest4,
) -> Option<(Vec<u8>, Vec<u8>)> {
    use usdm_decider::note_membership_air::{note_membership_step_new_acc, prove_note_member_step_bytes};
    let addr = node.da_seq_at_note_cm(cm)?;
    let reals = node.da_record_reals(addr)?;
    let slot = u8::try_from(reals.iter().position(|n| n.len() >= 32 && n[..32] == *cm)?).ok()?;
    let (siblings, dirs, root) = node.da_note_copath_in_block(addr, slot)?;
    let carrier = prove_note_member_step_bytes(leaf, &siblings, &dirs, root, binder, blind)?;
    let genesis = Node::MEMBERSHIP_GENESIS_ACC;
    let acc = note_membership_step_new_acc(genesis, root);
    let mut tip = Vec::with_capacity(4 * crate::spend_frontier::DIGEST_LANE_BYTES + 8);
    for d in [genesis, genesis, root, acc] {
        tip.extend_from_slice(&crate::spend_frontier::digest_to_lane_bytes(&d));
    }
    tip.extend_from_slice(&addr.to_le_bytes());
    Some((carrier, tip))
}

/// TEST — A REAL USDm BOND of `w.out0_value` over the input note `note_of_witness_for_test(w)`, which `node` must hold in
/// a FOLDED record: the production bond carrier (`prove_bond_validity_carrier_with_commit_bytes`), the one-step
/// membership carrier over that record (`prove_note_member_step_bytes`, blind = the witness's `lc_blind`, binder = the
/// bond's nullifier), the one-step tip (start ‖ prev ‖ root ‖ acc ‖ record addr, raw-lane form) and the statement signed
/// by `pk`'s own key. Everything `verify_carried_bond_tx` re-verifies at the fold. `None` when a piece cannot be built
/// (the note is not held in a record here, or a prover refuses).
pub fn real_bond_tx_for_test(
    node: &Node,
    w: &usdm_decider::whir_rec_block::SpendValidityWitness,
    pk: &[u8],
    sk: &[u8],
) -> Option<PqTx> {
    let b32 = crate::spend_frontier::leaf_to_cm_bytes;
    let weight = w.out0_value;
    let (_note, cm) = note_of_witness_for_test(w);
    let (blob, cms, nf, lc) = usdm_decider::whir_rec_block::prove_bond_validity_carrier_with_commit_bytes(w, weight, 0)?;
    let leaf = usdm_decider::whir_rec_block::spend_input_leaf(w)?;
    let (carrier, tip) = one_step_membership_for_test(node, &cm, leaf, nf, w.lc_blind)?;
    let mut output_notes = Vec::with_capacity(2 * crate::cover::PQ_NOTE_BYTES);
    for c in cms {
        let mut n = vec![0u8; crate::cover::PQ_NOTE_BYTES];
        n[..32].copy_from_slice(&b32(c));
        output_notes.extend_from_slice(&n);
    }
    // The constant-width tag set a wallet lays: the bond's ONE real nullifier (the bond class publishes no claim tag,
    // DB-329 §7e) padded with decoys seeded from the tx id, and the spend lane's own evidence over exactly that set —
    // the pool's production door (`nullifier_witnesses_gate`) judges it like any spend.
    let id = PqTx::content_id(&blob);
    let padded = crate::cover::pad_tx_nullifiers_to_fixed(&[b32(nf)], id.as_bytes())?;
    let (lane_witnesses, lane_absence) = node.spend_lane_evidence(&padded);
    let mut tx = grind_tx(
        &blob,
        blob.len() as u32,
        padded.iter().map(|t| Hash32(*t)).collect(),
        node.mempool().required_stamp_bits(),
    );
    tx.nullifier_witnesses = lane_witnesses;
    tx.nullifier_absence = lane_absence;
    tx.output_notes = output_notes;
    tx.membership_leaf_commit = b32(lc);
    tx.membership_carrier = carrier;
    tx.membership_tip = tip;
    let vid = crate::pqauth::pubkey_id(pk);
    let (locked, nfb) = (b32(cms[0]), b32(nf));
    // The statement is signed by the vid's OWN key over this very locked note and nullifier (DB-313 R2 b).
    let sig = crate::pqauth::ml_dsa_sign(&crate::pqauth::validator_bond_msg(&vid, weight, &locked, &nfb), sk)?;
    tx.bond_notes = crate::pqauth::bond_statement_encode(&vid, weight, pk, &sig);
    Some(tx)
}

/// A FULL block's worth of conforming carries — `cover::BLOCK_FIXED_SPEND_TX_COUNT` txs, the first carrying
/// `reals`. A block only assembles at the full constant shape, so a test that wants its spend to SETTLE must
/// supply the whole shape; one lone carry settles nothing (which is the cover rule working, not a bug).
pub fn conforming_block_txs(
    view: &crate::nf_sparse::RefSparseNf,
    tag: u8,
    reals: &[[u8; 32]],
    need: u32,
) -> Vec<PqTx> {
    (0..crate::cover::BLOCK_FIXED_SPEND_TX_COUNT)
        .map(|i| {
            let r: Vec<[u8; 32]> = if i == 0 { reals.to_vec() } else { Vec::new() };
            conforming_spend_tx(view, &[tag, i as u8], &r, need)
        })
        .collect()
}

/// Build a PRODUCTION-SHAPED spend tx: exactly `cover::TX_FIXED_NULLIFIER_COUNT` nullifiers — the caller's
/// REAL spends padded with decoys derived from the tx's OWN secret — each carrying a self-built copath chained
/// against `view` (the spender's own view of the tree). This is what a real wallet emits: every insertion is
/// OWNED, which is why a producer can fold the block without holding a tree. Tests that produce blocks with
/// spends MUST use this rather than `grind_tx`, whose bare nullifiers carry no copath and therefore settle
/// nothing under the constant-width consensus rule.
pub fn conforming_spend_tx(
    view: &crate::nf_sparse::RefSparseNf,
    blob: &[u8],
    reals: &[[u8; 32]],
    need: u32,
) -> PqTx {
    let tx_secret = *Hash32::hash(blob).as_bytes();
    let padded = crate::cover::pad_tx_nullifiers_to_fixed(reals, &tx_secret)
        .expect("reals fit inside the constant per-tx width");
    // Built against the PRE-state, NOT chained: independent wallets cannot see each other's txs, so every
    // carry proves non-membership against the block's pre-root. `batch_insert_root` is what makes that work.
    let witnesses: Vec<crate::nf_sparse::CompressedCopath> = padded
        .iter()
        .map(|nf| crate::nf_sparse::compress_copath(&view.copath(nf)))
        .collect();
    let nfs: Vec<Hash32> = padded.iter().map(|nf| Hash32(*nf)).collect();
    let id = PqTx::content_id(blob);
    let mut s = 0u64;
    loop {
        let tx = PqTx { fee_cm: [0u8; 32],
            clock_ms: 0,
            note_clues: Vec::new(),
            account_targets: Vec::new(),
            id,
            blob: blob.to_vec(),
            weight: 1,
            nullifiers: nfs.clone(),
            pow_stamp: s,
            output_notes: Vec::new(),
            stake_notes: Vec::new(),
            bond_notes: Vec::new(),
            nullifier_witnesses: witnesses.clone(),
            nullifier_absence: Vec::new(),
            membership_carrier: Vec::new(),
            membership_leaf_commit: [0u8; 32],
            membership_tip: Vec::new(),
            membership_folded_through: 0,
            spend_or_decoy: Vec::new(),
            member_carrier: Vec::new(),
            member_tuple: Vec::new(),
            pair_notes: Vec::new(),
        };
        if tx.stamp_work() >= need {
            return tx;
        }
        s += 1;
    }
}

pub fn dd_node() -> Node {
    let mut p = crate::params::ChainParams::default();
    p.genesis_parity_commit = crate::params::network_genesis_prefix("testnet");
    p.net_prefix_len = p.genesis_parity_commit.len();
    p.record_fold_depth = 0;
    let mut g = genesis_block();
    g.header = crate::block::genesis_header_for_network(&crate::params::network_genesis_prefix("testnet"));
    Node::with_params(g, p).expect("a testnet node builds")
}

/// Seat `n` (free at zero reserve), produce the block that carries it, and deliver that block to
/// `others`. Returns the seat's keys.
pub fn dd_seat(n: &mut Node, others: &mut [&mut Node], ts: u64) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, [u8; 32]) {
    let (pk, sk) = crate::pqauth::ml_dsa_keypair();
    let (ek, dk) = crate::pqkem::keypair();
    let vid = crate::pqauth::pubkey_id(&pk);
    let header = crate::membership_bond_tx::MembershipBondHeader {
        secp33: vec![2u8; 33],
        ed32: [9u8; 32],
        kem_ek: ek.clone(),
        nonce: crate::membership_bond_tx::fresh_seat_nonce(),
    };
    let sig = crate::pqauth::ml_dsa_sign(
        &crate::pqauth::validator_membership_msg(&vid, &header.digest()),
        &sk,
    )
    .expect("signs");
    assert_eq!(n.publish_membership_bond(&pk, &sig, header), AssetSpendOutcome::Published);
    let blk = n.produce(ts, Hash32::hash(b"fr"), Hash32::hash(b"mc")).expect("block");
    for o in others.iter_mut() {
        o.ingest_block(blk.clone(), ts + 3_000);
    }
    // ⛔ FIXTURE SHORTCUT, STATED (SATOSHI §6, 2026-10-04): the free membership seat now carries FINALITY weight only;
    // CUSTODY weight comes from a SAT bond (`Class::SatBond`), which these peg / credit / liquidation fixtures do not
    // build. The custody weight is seated DIRECTLY here, at weight 1 like the old membership seat, so the quorum
    // math every cell measures is unchanged. The SatBond DOOR has its own pins (`satoshi_pins`); this stand-in is
    // replaced by the real door once the node's automatic reward bond lands (docs/SATOSHI-NATIVE-TOKEN.md §4.3).
    n.admit_validator(vid, 1, 0).expect("the fixture seats custody weight");
    for o in others.iter_mut() {
        o.admit_validator(vid, 1, 0).expect("the fixture seats custody weight on the peer");
    }
    // ⛔ FIXTURE-DEFECT (lane eco, 2026-12-06, DD-SEAT-FOLD): the custody POINT registers only when the fold applies the seat
    // (`apply_membership_seat`), and under the canonical chain a block folds once FIN_WINDOW_LEVELS chain blocks stand above it
    // (fold.rs, 767295399). One block never folded, so every custody pin seated here read "registered point 0 … fold tip None"
    // (MEASURED 09:24: 15 of 16 red). Fold past the seat block on this node and its peers, as dd_sat_custody does.
    let _ = n.fold_past_blocks_for_test(others, ts, 10, b"dd-seat-fold-past");
    (pk, sk, ek, dk, vid)
}

/// ⭐ SATOSHI §6 — CUSTODY WEIGHT THROUGH THE REAL DOOR, for a custody fixture that seats with a free membership seat
/// (FINALITY weight + the custody point) and then needs custody WEIGHT, which only a SAT bond seats. `n`'s operator
/// wallet (in-process, `build_sat_bond_from_reward`) bonds the SAT reward `n` laid in its own block `reward_blk` — folded
/// on `n` already, since the bond's membership proof reads `n`'s own record — for the validator key `(pk, sk)`.
pub fn dd_sat_bond(n: &mut Node, reward_blk: &Block, pk: &[u8], sk: &[u8]) -> crate::sat_bond_tx::SatBondTx {
    let reward = crate::block::credit_set_iter(&reward_blk.credit_set, crate::block::credit_seal_key(&reward_blk.header, reward_blk.cover_key.as_ref()).as_ref(), &reward_blk.wide_objects)
        .expect("the block's credit set parses")
        .iter()
        .find_map(|o| match crate::chain_object::unframe(o) {
            Some((crate::chain_object::Class::SatoshiReward, p)) => crate::satoshi::SatoshiRewardTx::decode(p),
            _ => None,
        })
        .expect("the producer's block lays its SAT reward");
    let cm = reward.note_cm().expect("the reward names its note");
    let note = reward_blk
        .output_notes
        .chunks(crate::cover::PQ_NOTE_BYTES)
        .find(|c| c.len() == crate::cover::PQ_NOTE_BYTES && c[..32] == cm[..])
        .expect("the block carries the reward note whole")
        .to_vec();
    let wallet = crate::faucet::RecipientSecrets::for_test(&n.miner_seed());
    n.build_sat_bond_from_reward(&note, &wallet, pk, sk, &crate::pqkem::keypair().0).expect("the operator's wallet bonds its recorded reward")
}

/// Pool the `bonds` through `producer`'s admission door, lay them in ONE block at `ts`, deliver it to `others`, and fold
/// past it on the producer and its peers through the mesh lanes (10 ms apart, so it fits between a fixture's own
/// blocks) — each seat is decided by the fold's own SAT bond door on each node, never written into a set. Returns the
/// timestamp after the fold and the bond block plus the fold-past blocks this call laid (record fold depth + 2 blocks),
/// in order, for a fixture that replays its chain into a node that was not a peer.
pub fn dd_sat_custody(
    producer: &mut Node,
    others: &mut [&mut Node],
    bonds: &[crate::sat_bond_tx::SatBondTx],
    ts: u64,
    tag: &[u8],
) -> (u64, Vec<Block>) {
    for t in bonds {
        assert!(producer.publish_sat_bond(t).is_ok(), "the admission door pools the bond");
    }
    let blk = producer.produce(ts, Hash32::hash(tag), Hash32::hash(b"sat-custody-mc")).expect("the bond block");
    for o in others.iter_mut() {
        let got = o.ingest_block(blk.clone(), ts + 10);
        assert!(matches!(got, crate::relay::RelayOutcome::Added(_)), "a peer grafts the bond block: {got:?}");
    }
    let (after, mut made) = producer.fold_past_blocks_for_test(others, ts + 10, 10, tag);
    for t in bonds {
        assert_eq!(producer.validators().bond_of(&t.vid), u128::from(t.weight), "⛔ the bonder's node seats the SAT weight");
        for o in others.iter() {
            assert_eq!(o.validators().bond_of(&t.vid), u128::from(t.weight), "⛔ a peer fed only blocks seats the SAT weight");
        }
    }
    made.insert(0, blk);
    (after, made)
}

pub fn dd_gossip(from: &Node, to: &mut Node) {
    for id in from.mempool().all_tx_ids() {
        if let Some(tx) = from.mempool().get(&Hash32(id)) {
            let _ = to.ingest_tx(tx.clone());
        }
    }
}

/// ⛔ A SPINE-LESS, BOGUS-ROOT FRONTIER — NEVER HAND IT TO A SERVE THAT A PEER ADOPTS.
///
/// MEASURED 2026-10-04 (db249 + both executor re-propose pins RED for a week): a bundle served with this frontier
/// carries the anchor's certified POSITION but no peak spine, so the adopter kept its own shorter frontier while
/// its cursor moved to the anchor — "[fold-leaf-law] ⛔ the spine holds 1024 leaves but the fold base at position
/// 5 requires 1280" — and its fold stopped forever (spine stale), so the held mint block never folded on the
/// jumper and the pair's peg ledgers split. Production serves the node's OWN snapshot (node_runtime.rs
/// `spend_frontier_peaks_hex()`); every serve fixture does the same through `frontier_snapshot_for_test()`.
/// This helper survives only for the arms that pin a spine-less bundle ON PURPOSE (db296's refusal arm, db321).
pub fn dd_frontier(h: u64) -> FrontierSnapshot {
    FrontierSnapshot {
        root: *Hash32::hash(b"dd-frontier").as_bytes(),
        height: h,
        peaks_hex: String::new(),
    }
}

/// B grafts 8 of A's blocks, A runs 40 ahead, B adopts A's bundle. `depth` is both nodes' record-fold depth.
pub fn db270_jumped_pair(depth: u64) -> (Node, Node, u64) {
    let (mut a, mut b) = (db270_node(depth), db270_node(depth));
    let mut ts = 4_000u64;
    for _ in 0..8 {
        ts += 1_000;
        let blk = a.produce(ts, Hash32::hash(b"fr"), Hash32::hash(b"mc")).expect("A produces");
        let got = b.ingest_block(blk, ts + 100);
        assert!(matches!(got, crate::relay::RelayOutcome::Added(_)), "PRECONDITION: B grafts A's block: {got:?}");
    }
    assert_eq!(
        b.nf_fold_inputs_len() as u64,
        b.nf_fold_seq().saturating_sub(b.nf_fold_base().1),
        "CONTROL: before the jump B's span is exactly what its accumulator counts above its base"
    );
    for _ in 0..40 {
        ts += 1_000;
        a.produce(ts, Hash32::hash(b"fr"), Hash32::hash(b"mc")).expect("A runs ahead");
    }
    a.set_decider_verifier(Box::new(AcceptDecider));
    let resp = a.serve_sync_request(vec![1u8; 4096], a.frontier_snapshot_for_test()).expect("A serves a bundle");
    b.set_decider_verifier(Box::new(AcceptDecider));
    let outcome = b.handle_sync_response(&resp);
    assert!(matches!(outcome, Some(AdoptOutcome::Adopted(_))), "PRECONDITION: B jumps to A's tip: {outcome:?}");
    (a, b, ts)
}

/// THE PAGE LANE, IN-PROCESS (lane funds 2026-10-27): after a certified adopt the jumper's DAG anchors at the origin's
/// FOLD ROOT (`SyncBundle::anchor_block`, v31) and "the blocks between it and the certified tip arrive by ordinary gossip
/// and parent backfill" — `node_runtime::pull_block_batch` pages them before any child of the tip can graft. A Node-level
/// pin that grafts the origin's NEXT block right after the adopt measured `Buffered { missing: <the origin's tip> }`
/// (final-node-23.log, db270 R6 and the production-depth jump pin: NEVER-PASSED) — the page lane's absence, not a hole.
/// This delivers, ascending by blue score, every block the origin holds whole and the jumper lacks.
pub fn db270_backfill_pages(a: &Node, b: &mut Node, ts: u64) -> usize {
    let mut view = a.dag().dag_recent_view(usize::MAX);
    view.sort_by_key(|v| v.2);
    let mut delivered = 0usize;
    for (id, _, _, _, _) in view {
        if b.dag().get(&id).is_some() {
            continue;
        }
        if let Some(blk) = a.full_block_by_id(&id) {
            if matches!(b.ingest_block(blk, ts), crate::relay::RelayOutcome::Added(_)) {
                delivered += 1;
            }
        }
    }
    delivered
}

/// A testnet node at record-fold depth `depth` (the DB-270 pins' one constructor).
pub fn db270_node(depth: u64) -> Node {
    let mut p = crate::params::ChainParams::default();
    p.genesis_parity_commit = crate::params::network_genesis_prefix("testnet");
    p.net_prefix_len = p.genesis_parity_commit.len();
    p.record_fold_depth = depth;
    let mut g = genesis_block();
    g.header = crate::block::genesis_header_for_network(&crate::params::network_genesis_prefix("testnet"));
    Node::with_params(g, p).expect("a testnet node builds")
}

/// B's span against its own accumulator, and B's own carrier — the two DB-270 claims, one reader.
pub fn db270_assert_span_serves_its_own_carrier(b: &Node, arm: &str) {
    let (held, counted) = (b.nf_fold_inputs_len() as u64, b.nf_fold_seq().saturating_sub(b.nf_fold_base().1));
    assert_eq!(
        held, counted,
        "⛔⛔⛔ DB-270 ({arm}): the span holds {held} block(s) while the accumulator counts {counted} above the base"
    );
    let nf = *Hash32::hash(b"db270-never-spent-tag").as_bytes();
    assert!(
        b.self_build_spend_carrier(&[nf]).is_some(),
        "⛔⛔⛔ DB-270 ({arm}): the node cannot build its own spend's carrier — every node-built spend and mint on it \
         is refused"
    );
}

/// Seat V once through `a` (a fresh request with a fresh nonce, DB-258b) and return the block that carries it.
pub fn db258d_seat_once(a: &mut Node, pk: &[u8], sk: &[u8], vid: &[u8; 32], tag: &[u8], ts: u64) -> Block {
    let (kem_ek, _kem_dk) = crate::pqkem::keypair();
    let header = crate::membership_bond_tx::MembershipBondHeader {
        secp33: vec![2u8; 33],
        ed32: [9u8; 32],
        kem_ek,
        nonce: crate::membership_bond_tx::fresh_seat_nonce(),
    };
    let sig = crate::pqauth::ml_dsa_sign(&crate::pqauth::validator_membership_msg(vid, &header.digest()), sk)
        .expect("V signs its seat");
    assert_eq!(a.publish_membership_bond(pk, &sig, header), AssetSpendOutcome::Published, "PRECONDITION: V's seat pools");
    a.produce(ts, Hash32::hash(tag), Hash32::hash(b"db258d-mc")).expect("A produces the seat's block")
}

/// V unbonds through `a` under `owner`, and the block that carries the unbond is returned.
pub fn db258d_unbond_once(a: &mut Node, pk: &[u8], sk: &[u8], vid: &[u8; 32], owner: &[u8], tag: &[u8], ts: u64) -> Block {
    let (owner_ek, _odk) = crate::pqkem::keypair();
    let bucket = crate::account_da::bucket_id(owner);
    let (usig, usig_nonce) = a.sign_unbond_for_test(sk, vid, &crate::unbond_tx::unbond_clue_for_test(&bucket, &owner_ek));
    assert_eq!(a.publish_unbond(pk, &usig, &crate::unbond_tx::unbond_clue_for_test(&bucket, &owner_ek),usig_nonce), AssetSpendOutcome::Published, "PRECONDITION: V's unbond pools");
    a.produce(ts, Hash32::hash(tag), Hash32::hash(b"db258d-mc")).expect("A produces the unbond's block")
}

/// A real note minted through the peg-in lane on `a` (executor) with `b` attesting: returns the
/// deposit id, the note payload and the mint carrier (both reusable for a re-proposal).
/// ⭐ DB-240 — price `asset` on both parties. Since DB-124 every peg-in attestation requires a mark.
///
/// Each bonded signer signs its quote exactly as the production reporter does (`price_quote::sign_quote`). The
/// mark is then applied through the door every node runs at graft (`Node::mark_price_attested`: the ≥2/3 tally
/// and the median), on BOTH parties, adding no block. The peg fixtures' block structure is load-bearing: the
/// third-party and jump pins count and feed exact blocks. The PegOut proof prices the same way.
///
/// That a mark TRAVELS in a block and is PUBLISHED by the production gatherer is proven by its own pins
/// (`db240_*`, `db245_*`).
pub fn dd_price_asset(a: &mut Node, b: &mut Node, signers: &[(&[u8], &[u8])], asset: u32, price: u128) {
    let v = crate::pqauth::MlDsaVerifier;
    let epoch = a.current_price_epoch();
    let quotes: Vec<crate::price_mark_tx::PriceQuote> = signers
        .iter()
        .map(|(pk, sk)| {
            crate::price_quote::sign_quote(epoch, asset, price, pk, sk)
                .expect("a bonded key signs its quote")
                .quote
        })
        .collect();
    for n in [&mut *a, &mut *b] {
        assert!(
            matches!(n.mark_price_attested(epoch, asset, &quotes, &v), crate::peg::PegOutcome::PriceMarked(_)),
            "the fixture's bonded quorum marks the price through the door"
        );
    }
    assert!(
        a.price_mark_for(asset).is_some() && a.price_mark_for(asset) == b.price_mark_for(asset),
        "both parties hold the same mark"
    );
}

pub fn dd_lane_mint(
    a: &mut Node,
    b: &mut Node,
    a_pk: &[u8],
    a_sk: &[u8],
    b_pk: &[u8],
    b_sk: &[u8],
    b_dk: &[u8],
    reserve: &str,
    dep: [u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let verifier = crate::pqauth::MlDsaVerifier;
    let owner = test_owner();
    let mint: u64 = 2_000;
    // DB-240: the deposit is priced by the chain's own ≥2/3 mark before anyone is asked to attest it.
    dd_price_asset(a, b, &[(a_pk, a_sk), (b_pk, b_sk)], crate::peg::NATIVE_PEG_ASSET_ID, crate::liquidation::PRICE_SCALE);
    let note_sk = usdm_decider::poseidon2_compress::lanes_of(&[0xd0u64, 0xd1, 0xd2, mint]);
    let (mint_carrier, cm, _dc) = usdm_decider::whir_rec_block::prove_mint_validity_committed_bytes(mint, &note_sk, &test_d_blind())
        .expect("the mint-validity carrier proves");
    let cm_bytes = crate::spend_frontier::leaf_to_cm_bytes(cm);
    let mut note = Vec::with_capacity(crate::cover::PQ_NOTE_BYTES);
    note.extend_from_slice(&cm_bytes);
    note.resize(crate::cover::PQ_NOTE_BYTES, 0);
    let n1 = a.peg_proposal_nonce_for(&dep);
    let p_in = a.propose_peg_in(0, dep, 3_000, mint as u128, test_recipient(&dep), reserve, n1, test_d_blind()).expect("A proposes");
    assert!(a.peg_attest_note_proposal(p_in.clone(), None, true, 1_000));
    let att_in = b.attest_peg_in(&p_in, b_dk, b_pk, b_sk, 1_000).expect("B attests the mint");
    assert!(a.peg_attest_ingest(&att_in, &verifier));
    let extra_in = a.peg_attestations_for(&dep);
    let published = a.execute_peg_in(
        dep, 3_000, mint as u128, test_recipient(&dep), &note, &mint_carrier, reserve, a_pk, a_sk, &extra_in, &verifier, &owner, n1, test_d_blind(),
    );
    assert!(matches!(published, crate::peg::PegOutcome::ConfidentialPublished), "{published:?}");
    (note, mint_carrier)
}

/// ROGUE PRODUCER — a block laid by `rogue` that carries `wire` (a framed object in its full wire form) as a class
/// object: the carriage rides `credit_set`, its notes ride the body, the object's one-time tag rides the lane, and
/// every header root is recomputed. The peer judges it through `ingest_block_preverified` (the structural doors
/// without the grind), then its fold. The shape `a_second_mint_of_one_asset_carried_by_a_rogue_producer_credits_no_peer`
/// uses, lifted into one helper for the rogue-role census cells.
/// `carriage` is the bytes the rogue puts in `credit_set` VERBATIM — `carriage_of(honest_wire)` for a well-formed
/// object, or raw edited bytes for one the codec refuses (a rogue does not use our encoder); `notes` are the body
/// bytes it lays beside them.
/// TEST — §BR-5: a ticketed redeem exactly as a requester's node builds one for `n`'s bonded custodians (deterministic message):
/// each custodian's request SLOT (the destination kind), the ticketed commitment the quorum signs, and the ticket parts the
/// object carries (each custodian's envelope carrying `leg_blind`, and the ONE epoch ciphertext — §BR-9a step c). The ticket
/// key is encapsulated to `n`'s sealing key for `pay_after` when it has one, else to `epoch_release::test_epoch_keypair()`.
pub struct TicketedRedeemForTest {
    pub slots: std::collections::BTreeMap<[u8; 32], String>,
    pub commit: [u8; 32],
    pub parts: crate::peg_out_tx::TicketParts,
}

impl TicketedRedeemForTest {
    pub fn slot(&self, id: &[u8; 32]) -> &str {
        self.slots.get(id).map(String::as_str).expect("a custodian of this redeem")
    }
}

#[allow(clippy::too_many_arguments)]
pub fn ticketed_redeem_for_test(
    n: &Node,
    nf: &[u8; 32],
    redeem_to: &[u8],
    pay_after: u64,
    redeem_blind: &crate::spend_frontier::Digest4,
    leg_blind: crate::spend_frontier::Digest4,
    burn: u128,
    owner_clue: &[u8],
) -> TicketedRedeemForTest {
    let custodians = n.validators().bonded_custodian_eks();
    let m: [u8; 32] = std::array::from_fn(|i| nf[i] ^ 0x5c);
    let pk = match n.peg().epoch_keys().sealing_epoch(pay_after) {
        Some((_, pk)) => pk,
        None => crate::epoch_release::test_epoch_keypair().0,
    };
    let (_, epoch_ct, ticket, commit) =
        crate::epoch_release::seal_ticket(&pk, &m, redeem_to, pay_after, redeem_blind).expect("the ticket builds");
    // USDM-ANY-COIN: the destination's own row names the USDm kind (as the /peg_out_execute door seals it)
    let row = crate::bridge_assets::by_address(&String::from_utf8_lossy(redeem_to));
    let mut slots = std::collections::BTreeMap::new();
    let mut envelopes = Vec::new();
    for (id, ek) in &custodians {
        let slot = crate::cashout_ticket::request_slot(row);
        let secret = crate::peg_attest::RequestSecret {
            value_a: burn,
            value_b: burn,
            address: slot.clone(),
            owner_clue: if owner_clue.is_empty() { vec![1u8] } else { owner_clue.to_vec() },
            d_blind: leg_blind,
            pay_after,
            slot_tag: [0u8; 32], // a redeem
            sweep: None,
            refund: None,
        };
        envelopes.push((*id, crate::peg_attest::seal_request_to(ek, &secret).expect("seals")));
        slots.insert(*id, slot);
    }
    TicketedRedeemForTest { slots, commit, parts: (ticket, envelopes, epoch_ct) }
}

/// [`dd_rogue_block_carrying`] for an object that owns SEVERAL lane tags (a DSOL call: its fee nullifier and every `Nullifier`
/// effect) — every tag rides the block's lane, as an honest producer's `publish_spending_object_nfs` lays them.
pub fn dd_rogue_block_carrying_tags(rogue: &mut Node, carriage: Vec<u8>, notes: Vec<u8>, own_tags: &[[u8; 32]], ts: u64, seed: &[u8]) -> Block {
    let mut blk = rogue.produce(ts, Hash32::hash(seed), Hash32::hash(b"rogue-mc")).expect("the rogue lays a block");
    blk.output_notes = notes;
    blk.seal_output_notes();
    blk.note_commitments = rogue.note_commitment_carrier_for_test(&blk.output_notes);
    blk.header.note_commitments_root = Hash32::hash(&blk.note_commitments);
    (blk.credit_set, blk.wide_objects) = crate::block::seal_carriages(&[carriage], &crate::block::credit_seal_key(&blk.header, blk.cover_key.as_ref()).expect("the fixture block carries its cover key")).expect("the fixture's objects fit the sealed width");
    blk.header.credit_set_root = crate::block::credit_set_root_of(&blk.credit_set);
    for t in own_tags {
        blk.nullifier_proof.padded_tags.push(*t);
    }
    blk.header.nullifier_tags_root = crate::block::nullifier_tags_root_of(&blk.nullifier_proof.padded_tags);
    lay_tag_evidence_for_test(rogue, &mut blk, own_tags);
    blk
}

/// ⭐ THE HAND-BUILT BLOCK CARRIES ITS TAGS' EVIDENCE, as every produced block does (`produce`: `tag_evidence_for` over the
/// block's FINAL tag list, bound by `tag_evidence_root`). Since blocks carry evidence for every tag (PRIVATE SHARDING §2.2),
/// a tag with none is judged spent by every node, at once.
/// MEASURED 2026-11-11 (lane goods): eleven hand-built fixtures (the two below, and the recipes in
/// `dex_cross_party_scenarios`, `satoshi_pins`, `rogue_role_pins`, `node::pins` and `asset_tx::tests`) pushed an object's
/// tags AFTER `produce` had built the evidence, so the pushed tags had none; every peer then revoked the object's spend at
/// the fold ("DB-358: 1 output(s) of a spend whose nullifier an EARLIER spender already consumed were revoked"). The
/// HONEST control of every rogue-role cell built that way was red (15 pins of DsolDeploy, DsolCall and DsolFeeUpdate on
/// main 9486d6f0, the five of DirEntry, the fill recipe's), and a cell with no control passed for the wrong reason: its
/// block was refused for the missing evidence, never by the class door or the lane rule it names. Every such fixture now
/// calls this after it reseals its tag root: the rogue lays the evidence its own node holds for each tag (a tag already
/// spent has none, which is the replay cell's point).
pub fn lay_tag_evidence_for_test(rogue: &Node, blk: &mut Block, own_tags: &[[u8; 32]]) {
    let real: std::collections::HashSet<[u8; 32]> = own_tags.iter().copied().collect();
    blk.tag_evidence = rogue.tag_evidence_for(&blk.nullifier_proof.padded_tags, &real);
    blk.header.tag_evidence_root = crate::block::da_sidecar_root_of(&blk.tag_evidence);
}

pub fn dd_rogue_block_carrying(rogue: &mut Node, carriage: Vec<u8>, notes: Vec<u8>, own_tag: [u8; 32], ts: u64, seed: &[u8]) -> Block {
    let mut blk = rogue.produce(ts, Hash32::hash(seed), Hash32::hash(b"rogue-mc")).expect("the rogue lays a block");
    blk.output_notes = notes;
    blk.seal_output_notes();
    blk.note_commitments = rogue.note_commitment_carrier_for_test(&blk.output_notes);
    blk.header.note_commitments_root = Hash32::hash(&blk.note_commitments);
    (blk.credit_set, blk.wide_objects) = crate::block::seal_carriages(&[carriage], &crate::block::credit_seal_key(&blk.header, blk.cover_key.as_ref()).expect("the fixture block carries its cover key")).expect("the fixture's objects fit the sealed width");
    blk.header.credit_set_root = crate::block::credit_set_root_of(&blk.credit_set);
    blk.nullifier_proof.padded_tags.push(own_tag);
    blk.header.nullifier_tags_root = crate::block::nullifier_tags_root_of(&blk.nullifier_proof.padded_tags);
    lay_tag_evidence_for_test(rogue, &mut blk, &[own_tag]);
    blk
}

/// Seat both nodes, confirm a deposit and PUBLISH its honest peg-in on `node_a` (pooled and staged, NOT laid).
/// Returns the deposit and the full wire of the framed object exactly as `node_a` would carry it. The PegIn census
/// cells start here.
pub fn dd_pool_a_peg_in(node_a: &mut Node, node_b: &mut Node) -> ([u8; 32], Vec<u8>) {
    let (a_pk, a_sk, _a_ek, _a_dk, _a_id) = dd_seat(node_a, &mut [node_b], 6_000);
    let (b_pk, b_sk, _b_ek, b_dk, _b_id) = dd_seat(node_b, &mut [node_a], 9_000);
    let reserve_s = reserve_for(node_a, &test_d_blind());
    let reserve = reserve_s.as_str();
    crate::node::tests::fund_test_deposit(node_a, reserve, &test_d_blind(), 100_000_000); // §BR-2: the coin and the depositor's sweep authorization
    let dep = crate::peg::deposit_id_for_reserve_address(reserve);
    let _ = dd_lane_mint(node_a, node_b, &a_pk, &a_sk, &b_pk, &b_sk, &b_dk, reserve, dep);
    // `execute_peg_in` POOLS the framed object as a tx (`tx.blob`); the producer lifts it into `credit_set` at
    // `produce`. `node_b` never pools it: the block must carry what applies it.
    let wire = node_a
        .mempool()
        .all_tx_ids()
        .into_iter()
        .filter_map(|id| node_a.mempool().get(&Hash32(id)).map(|tx| tx.blob.clone()))
        .find(|blob| matches!(crate::chain_object::unframe(blob), Some((crate::chain_object::Class::PegIn, _))))
        .expect("CALIBRATION: the publisher pooled its framed peg-in for its next block");
    (dep, wire)
}

/// Re-encode a peg-in's wire with `edit` applied to its decoded parts (header, attestors) — the rogue's workshop.
pub fn dd_peg_in_rewired(
    wire: &[u8],
    edit: impl FnOnce(&mut crate::peg_in_tx::PegInHeader, &mut Vec<crate::psm::MintAttestor>),
) -> Vec<u8> {
    let (_, payload) = crate::chain_object::unframe(wire).expect("framed");
    let (mut h, pc, mc, bs, mut att, note, sealed, clue) = crate::peg_in_tx::decode(payload).expect("decodes");
    edit(&mut h, &mut att);
    crate::peg_in_tx::wire(&h, &pc, &mc, &bs, &att, &note, &sealed, &clue)
}

/// A ROGUE peg-in CARRIAGE laid by hand: the honest object decoded, `edit` applied to its header and attestors, and
/// its note replaced by the 64-byte reference `cm ‖ blake3(payload)` the credit set demands — for objects the codec
/// refuses (`carriage_of` would return None), so a rogue block carrying them reaches the CODEC door rather than the
/// shape door's `CreditSetNotCarriage`.
pub fn dd_peg_in_rogue_carriage(
    wire: &[u8],
    edit: impl FnOnce(&mut crate::peg_in_tx::PegInHeader, &mut Vec<crate::psm::MintAttestor>),
) -> Vec<u8> {
    let (_, payload) = crate::chain_object::unframe(wire).expect("framed");
    let (mut h, pc, mc, bs, mut att, note, sealed, clue) = crate::peg_in_tx::decode(payload).expect("the honest object decodes");
    edit(&mut h, &mut att);
    let mut note_ref = Vec::with_capacity(64);
    note_ref.extend_from_slice(&note[..32]);
    note_ref.extend_from_slice(Hash32::hash(&note).as_bytes());
    crate::peg_in_tx::wire(&h, &pc, &mc, &bs, &att, &note_ref, &sealed, &clue)
}

/// The honest block `blk` (laid by `publisher`) grafts on `peer`, then one more block from the publisher rides after
/// it, so the peer's selected chain is the publisher's and its fold reaches the honest block whatever sibling the
/// peer laid itself (a tie-break between two blocks of one height decides nothing about the chain; the next block
/// does). Returns nothing; asserts both grafts.
pub fn dd_graft_then_settle(publisher: &mut Node, peer: &mut Node, blk: Block, ts: u64, seed: &[u8]) {
    let grafted = peer.ingest_block(blk, ts);
    assert!(matches!(grafted, crate::relay::RelayOutcome::Added(_)), "the peer grafts the honest block: {grafted:?}");
    let next = publisher.produce(ts + 1_000, Hash32::hash(seed), Hash32::hash(b"mc")).expect("the publisher's next block");
    let grafted = peer.ingest_block(next, ts + 1_500);
    assert!(matches!(grafted, crate::relay::RelayOutcome::Added(_)), "the peer grafts the publisher's next block: {grafted:?}");
    let _ = publisher.fold_canonical_records();
    let _ = peer.fold_canonical_records();
}

pub fn vid(n: u8) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[0] = n;
    a
}

/// DB-274 P4b (§8.15) theft fixture: three custodians; custodian 2 is the thief in every pin below.
pub fn p4b_custodians() -> Vec<crate::bridge::Custodian> {
    (0..3u8).map(|i| crate::bridge::Custodian::generate(&[110 + i; 32])).collect()
}

/// Bond `custodians` at 5,000 each on `n`, each with a locked collateral note (so an unbond moves the note into
/// `unbonding`, where the evidence window can still reach it).
pub fn p4b_bond(n: &mut Node, custodians: &[crate::bridge::Custodian]) {
    for (i, c) in custodians.iter().enumerate() {
        let mut locked = vec![0u8; crate::cover::PQ_NOTE_BYTES];
        locked[..32].copy_from_slice(Hash32::hash(&[b"p4b-locked".as_slice(), &[i as u8]].concat()).as_bytes());
        n.admit_bond_unverified(c.id(), 5_000, locked, 0);
        n.register_validator_custody(c.id(), c.secp_compressed(), c.xmr_point());
    }
}

/// An UNAUTHORIZED reserve movement (a foreign send with no valid authorization certificate).
pub fn p4b_stolen() -> Vec<u8> {
    crate::bond_tally::reserve_move_statement(
        "BTC",
        b"tb1pP4BTHIEF",
        &usdm_decider::poseidon2_compress::lanes_of(&[4, 4, 4, 4]),
        &[0x4bu8; 32],
        11,
    )
}

/// §BR-3 17.5: the loss every theft fixture attests (1 BTC in sats).
pub const P4B_LOSS: u64 = 100_000_000;

/// A theft certificate: `signers` attest the v3 message over `statement`, `offenders` and the fixture's loss.
pub fn p4b_cert(
    signers: &[&crate::bridge::Custodian],
    statement: &[u8],
    offenders: &[[u8; 32]],
) -> crate::bond_tally::PqThresholdCert {
    let msg = crate::theft_tx::theft_msg(statement, &crate::theft_tx::canonical_offenders(offenders), P4B_LOSS);
    crate::bond_tally::PqThresholdCert { attestors: signers.iter().map(|c| c.attest(&msg)).collect() }
}

/// `bond_set` with its theft entry's object replaced by `blob`: the lane a HOSTILE producer could lay, carrying an
/// object no pool door admits, so the FOLD door is the one that must refuse it. Other entries ride unchanged.
/// cons: none — test support only: one carried lane re-encoded in memory and nothing persisted; its size is the
/// block's own bond set, f(fixed constants).
/// Two carried bond lanes as ONE step's lane: their entries in order (read the way production reads a lane, up to its
/// constant-width padding), padded back to the wider lane's width. Concatenating two padded lanes raw would end the parse at
/// the first lane's padding, so the second lane's entries would never be read.
pub fn p4b_join_lanes(first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for lane in [first, second] {
        for tx in Node::bond_set_entries(lane).0 {
            let enc = postcard::to_stdvec(&tx.expect("a carried entry decodes")).expect("the entry re-encodes");
            out.extend_from_slice(&(enc.len() as u32).to_le_bytes());
            out.extend_from_slice(&enc);
        }
    }
    let width = first.len().max(second.len());
    if out.len() < width {
        out.resize(width, 0);
    }
    out
}

pub fn p4b_recarry(bond_set: &[u8], blob: &[u8]) -> Vec<u8> {
    // The lane is read the way production reads it (`Node::bond_set_entries`): length-prefixed entries up to the first
    // zero length — the constant-width lane's padding (§POLES) — and the re-encoded lane is padded back to the same width.
    let mut out = Vec::new();
    let (entries, _tail) = Node::bond_set_entries(bond_set);
    for tx in entries {
        let mut tx = tx.expect("a carried entry decodes");
        if crate::chain_object::unframe(&tx.blob).is_some_and(|(c, _)| c == crate::chain_object::Class::ReserveTheft) {
            tx.blob = blob.to_vec();
        }
        let enc = postcard::to_stdvec(&tx).expect("the entry re-encodes");
        out.extend_from_slice(&(enc.len() as u32).to_le_bytes());
        out.extend_from_slice(&enc);
    }
    if out.len() < bond_set.len() {
        out.resize(bond_set.len(), 0);
    }
    out
}

// A local accept-all verifier for the WIRING test; the verify soundness (reject tamper/wrong key)
// is proven in crate::pqauth's own adversarial tests.
pub struct AcceptVerifier;
impl crate::pqauth::PqVerifier for AcceptVerifier {
    fn verify(&self, _pubkey: &[u8], _msg: &[u8], _sig: &[u8]) -> bool {
        true
    }
}

// A local accept-all decider verifier for the WIRING test; the real WHIR verify soundness (honest
// proof verifies, tamper/oversize reject) is proven in crate::whir_decider's adversarial tests.
pub(super) struct AcceptDecider;
impl crate::decider::ConsensusVerifier for AcceptDecider {
    fn verify_bundle(&self, _b: &crate::decider::DeciderBundle) -> bool {
        true
    }
}

/// A fresh temp datadir for one DB-270 restart pin.
pub fn db270_tmp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "usdmd-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// The small-horizon params the DB-270 restart pins run at (the fold base advances within ~100 blocks).
pub fn db270_restart_params() -> ChainParams {
    let mut p = ChainParams::default();
    p.record_fold_depth = 2;
    p.merge_depth_cap = 2;
    p.governance_set_unbonding_blocks(0); // §BR-3 17.2: this fixture's unbonding window is the merge/fold horizon
    p.daa_sample_len = 4;
    p
}

pub fn db358_respend_on_the_block_path(mangle_fold: bool) {
    use usdm_decider::poseidon2_compress::lanes_of;
    use usdm_decider::whir_rec_block::{prove_spend_validity_carrier_with_commit_bytes, SpendValidityWitness};
    // The verdict is decided at the CANONICAL RECORD FOLD (docs/DB-358 §5c), so both nodes fold at the tip: the
    // production depth only delays the same decision, and `canonical_record_fold_tests` pin that depth.
    // The TESTNET identity: its genesis mint allowance lets `fund_inputs_for_test` carry the inputs under a credit
    // every peer's §BA door accepts (DB-354 names the mainnet refusal).
    let mut a = testnet_party_folding_at_tip();
    let mut b = testnet_party_folding_at_tip();
    let b32 = crate::spend_frontier::leaf_to_cm_bytes;
    let witness = |sk: [u64; 4], out0: [u64; 4]| SpendValidityWitness {
        value_in: 1_000_000_000,
        owner: usdm_decider::whir_rec_block::NoteOwner::from_test_key(lanes_of(&sk)),
        value_out: (1_000_000_000) - 100000,
        fee: usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC, // §BR-14
        // per-send blinding (DB-329 §7f): spends share at most their INPUT's nullifier, never a claim tag
        lc_blind: lanes_of(&[0x363, out0[0], out0[1], sk[0]]),
        out0_value: (999_999_000) - 100000,
        out0_opening: lanes_of(&out0),
        out1_value: 1_000,
        // The change is keyed off the spend's own out0, so no two spends share a note. MEASURED on the first run:
        // with one shared change key the producer's `[assemble-dup]` rightly skipped spend #2 and the control —
        // their change note was already on chain — and B was never asked anything.
        out1_opening: lanes_of(&[7, out0[0], out0[1], out0[2]]),
    };
    // One spend as a producer lays it (the DB-223 pin's construction): the tx, its first output's commitment, and
    // the real nullifier it reveals. `pad` keeps the decoy tags distinct across spends, so the ONLY shared tag
    // between spend #1 and spend #2 is the real nullifier.
    // ⭐ DB-223 Q7 (the fixture rebuilt over REAL recorded notes, 2026-10-04): a spend counts only with its input's
    // member proof, so each input is FUNDED and folded first (`fund_inputs_for_test`) and every spend carries the
    // member leg a wallet attaches (`attach_member_leg_for_test`). Before: the control spend's input never existed,
    // so the peer refused it under Q7 and the pin failed its own calibration — exactly as that calibration foretold.
    let spend = |node: &Node, w: &SpendValidityWitness, pad: &str| {
        let (blob, cms, nf, lc, _d) =
            crate::note_transition::prove_wallet_spend(w).expect("an honest validity proof");
        let mut output_notes = Vec::with_capacity(2 * crate::cover::PQ_NOTE_BYTES);
        for cm in cms {
            let mut n = vec![0u8; crate::cover::PQ_NOTE_BYTES];
            n[..32].copy_from_slice(&b32(cm));
            output_notes.extend_from_slice(&n);
        }
        let nfs = crate::note_transition::test_spend_tag_list(nf, w, pad);
        let mut tx = grind_tx(&blob, blob.len() as u32, nfs, node.mempool().required_stamp_bits());
        tx.output_notes = output_notes;
        tx.note_clues = crate::note_transition::fixture_note_clues(&cms);
        tx.membership_leaf_commit = b32(lc);
        let input = note_of_witness_for_test(w).1;
        attach_member_leg_for_test(node, &mut tx, &input, w, nf, &cms);
        (tx, b32(cms[0]), b32(nf))
    };
    let carries = |notes: &[u8], cm: [u8; 32]| {
        notes.chunks(crate::cover::PQ_NOTE_BYTES).any(|n| n.len() >= 32 && n[..32] == cm)
    };
    let one_input = [0x358, 0x0f, 2, 2];
    let (w1, w2, w3) = (
        witness(one_input, [1, 1, 1, 1]),
        witness(one_input, [2, 2, 2, 2]),
        witness([0x358, 0x0f, 3, 3], [3, 3, 3, 3]),
    );
    let _ = fund_inputs_for_test(&mut a, &mut [&mut b], &[&w1, &w3], 4_000);
    let (tx1, out1, nf1) = spend(&a, &w1, "db358-first");
    let (tx2, out2, nf2) = spend(&a, &w2, "db358-second");
    let (tx3, out3, nf3) = spend(&a, &w3, "db358-control");
    assert_eq!(nf1, nf2, "CALIBRATION: both spends reveal ONE nullifier — the same input spent twice");
    assert_ne!(nf3, nf1, "CALIBRATION: the control reveals a fresh nullifier");
    assert!(out1 != out2 && out2 != out3, "CALIBRATION: the three spends pay three different notes");

    a.ingest_tx_unverified(tx1).expect("A pools the first spend");
    let blk1 = a
        .produce(5_000, Hash32::hash(b"db358-fr1"), Hash32::hash(b"db358-mc1"))
        .expect("A lays block 1");
    assert!(carries(&blk1.output_notes, out1), "CALIBRATION: block 1 carries the first spend's output");
    let first = b.ingest_block(blk1, 9_000);
    eprintln!("[db358] B's outcome for block 1 (the first spend): {first:?}");
    assert!(matches!(first, crate::relay::RelayOutcome::Added(_)), "B grafts block 1");

    a.ingest_tx_unverified(tx2).expect("A pools the second spend of the same input past its own door");
    a.ingest_tx_unverified(tx3).expect("A pools the control spend");
    let blk2 = a
        .produce(6_000, Hash32::hash(b"db358-fr2"), Hash32::hash(b"db358-mc2"))
        .expect("A lays block 2");
    assert!(
        carries(&blk2.output_notes, out2),
        "CALIBRATION: block 2 carries the second spend's output — otherwise this asks B nothing"
    );
    assert!(carries(&blk2.output_notes, out3), "CALIBRATION: block 2 carries the control's output");
    let mut blk2 = blk2;
    if mangle_fold {
        // the fold rides OUTSIDE the block id: a relay can replace it and the id B checks does not move
        let id = blk2.id();
        blk2.nullifier_proof.fold = vec![0xAB; 1_535];
        assert_eq!(blk2.id(), id, "CALIBRATION: the carried fold is not bound into the block id");
    }
    let second = b.ingest_block(blk2, 10_000);
    eprintln!("[db358] B's outcome for block 2 (a re-spend + a fresh control): {second:?}");
    assert!(
        b.holds_record_with_cm(&out3),
        "CALIBRATION: B credits the FRESH control spend riding the same block — a funded input with its member leg \
         (DB-223 Q7), so a green below is not vacuous"
    );
    assert!(
        !b.holds_record_with_cm(&out2),
        "⛔⛔⛔ B CREDITED A DOUBLE SPEND: block 2 revealed a nullifier block 1 had already spent, and B — fed only \
         the blocks — recorded the second spend's 999,999,000-unit output. Nothing on the block path refuses a \
         nullifier the spent set already holds (a duplicate sparse insert is a no-op)."
    );
}

pub fn the_certified_base_plus_the_served_span_reproduce_the_nodes_own_a_tip() {
    use usdm_decider::nf_sparse_air::{nf_unspent_step_new_acc, sparse_fold_digest_nfs};
    let dir = std::env::temp_dir().join(format!(
        "usdmd-{}-{}-{}",
        "movingbase",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut p = ChainParams::default();
    p.record_fold_depth = 2;
    p.merge_depth_cap = 2;
    p.governance_set_unbonding_blocks(0); // §BR-3 17.2: this fixture's unbonding window is the merge/fold horizon
    // Shrink `keep_depth` (2·merge_depth_cap + daa_sample_len + margin) so the QUANTIZED base
    // boundary — floor(horizon / keep_depth) · keep_depth — actually steps inside this run. With the
    // default 60-block DAA sample it would take hundreds of blocks and the pin would pass vacuously
    // on a base still at genesis.
    p.daa_sample_len = 4;
    let mut n = Node::with_params(genesis_block(), p).unwrap();
    n.enable_block_window(dir.join("pruning-window-test"));
    n.relay.dag_mut().override_prune_bounds_for_test(4, 4);
    assert_eq!(
        n.nf_fold_base().0,
        Node::nf_unspent_acc_genesis(),
        "calibration: a fresh node's base IS the genesis accumulator"
    );
    for i in 0..90u64 {
        let _ = n
            .produce(5_000 + 1_000 * i, Hash32::hash(b"fr"), Hash32::hash(b"mc"))
            .expect("the node produces");
    }

    let (base, absorbed) = n.nf_fold_base();
    let span = n.nf_fold_inputs_page(0, 1_024);
    let a_tip = n.nf_unspent_acc();

    // CALIBRATION — the horizon must actually have moved, or this pin proves nothing about a base
    // that advances. A base still at genesis with an empty span would pass the identity vacuously.
    assert!(
        absorbed > 0 && base != Node::nf_unspent_acc_genesis(),
        "⛔ calibration: the base never advanced past genesis (absorbed {absorbed}) — the horizon did \
         not pass, so the identity below would be vacuous"
    );
    assert!(
        !span.is_empty(),
        "⛔ calibration: the served span is empty, so folding it proves nothing"
    );
    // BOUNDED, NOT CHAIN-SHAPED: the span is the window, cut at `keep_depth`, never the 90 blocks
    // produced. This is the property that took the wallet's fold off the banned per-chain shape.
    assert!(
        (span.len() as u64) < 90,
        "⛔ the served span is not bounded by the window — it holds {} of 90 produced blocks",
        span.len()
    );

    let fold = |acc: crate::spend_frontier::Digest4,
                s: &[(crate::block::BlockId, crate::spend_frontier::Digest4, Vec<[u8; 32]>)]| {
        let mut out = acc;
        for (_id, pre, tags) in s {
            out = nf_unspent_step_new_acc(out, *pre, sparse_fold_digest_nfs(tags, *pre));
        }
        out
    };

    assert_eq!(
        fold(base, &span),
        a_tip,
        "⛔⛔⛔ base ⊕ span != A_tip. A spender folding what this node serves cannot reach the \
         accumulator this node admits against, so NO wallet-built absence carrier can ever verify \
         and no user can spend. (absorbed {absorbed}, span {} block(s))",
        span.len()
    );

    // REFUTATION 1 — a tampered tag must break the identity.
    let mut tampered = span.clone();
    tampered[0].2[0][0] ^= 1;
    assert_ne!(
        fold(base, &tampered),
        a_tip,
        "⛔ a span with a flipped tag byte still reproduces A_tip — the fold is not binding the tags"
    );
    // REFUTATION 2 — a dropped block must break it too (absence over a shorter span is not absence).
    let short: Vec<_> = span[1..].to_vec();
    assert_ne!(
        fold(base, &short),
        a_tip,
        "⛔ a span missing a block still reproduces A_tip — a spender could hide the block that \
         settled its own input"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// ⛔⛔⛔ THE NO-GROWTH PIN BELOW CANNOT FAIL, AND THAT IS WHY GIGABYTES SHIPPED UNDER IT.
///
/// `node_state_is_constant_size_no_growth_regardless_of_block_count` drives 2,000 iterations of
/// `record_note_payload`, and that function only STAGES notes into a pending buffer — it writes no
/// record, claims no ordinal and never touches `da_mem`. So the snapshot it compares is byte-identical
/// because nothing was recorded, not because the node is constant-size. It is the "assertion that
/// cannot fail" this project bans, sitting on the one property the node is supposed to guarantee.
///
/// MEASURED on the live testnet 2026-09-04, with that pin green the whole time: a node one hour old
/// held `records_held` 15,946 with a 5,707 MB footprint, and a longer-lived one reached 68 GB. The
/// user's standard is a few MB, phone-class, constant — *"the nodes did not grow with chain length or
/// activity"*, and that is a REGRESSION we introduced.
///
/// This pin drives the REAL path every produced and ingested block takes — `record_note_payload_for`,
/// which the doc on that function calls the one door "produce, ingest, peg, stake, bond all arrive
/// here" — with the payload an ordinary block actually carries: EMPTY. An idle block is the dominant
/// case on a 500 ms chain, and its record is a pure function of its address
/// (`cover::public_idle_seed_note` + the deterministic fill), so holding it stores nothing the node
/// cannot regenerate.
///
/// It asserts the ATTRIBUTED census, so a failure NAMES the map that grew instead of reporting a
/// number nobody can act on. Scale is three ladder spans — past the retention rule's own horizon, so a
/// bound that genuinely holds has been exercised rather than merely not yet reached.
/// cons: ~12k in-memory record writes, a few seconds; no I/O, no network.
/// Build a node, drive `n` idle blocks through the REAL record+fold path, run the node's own retention
/// sweep, and return `(census, idle seeds that ended up in the spendable set)`.
#[cfg(test)]
pub fn census_after_idle_blocks(n: u64) -> (Vec<(&'static str, usize, usize)>, usize) {
    let mut node = Node::new(genesis_block()).unwrap();
    for i in 0..n {
        let id = Hash32::hash(&[b"no-growth-idle-block".as_slice(), &i.to_le_bytes()].concat());
        let addr = node.record_note_payload_for(Some(id), i, &[], None);
        // `fold_record_into_spine` is the fold's own ordinal assigner: it claims the canonical
        // position, seals a completed ladder span and calls `prune_cold_ordinal_rows` for the cold
        // end. A pin that only WRITES records measures a path no node takes — the first version of
        // this test did exactly that, reported "dropped 0" for want of any ordinal at all, and would
        // have sent me hunting a retention rule the rows had never reached. Genesis holds ordinal 0.
        let _ = node.fold_record_into_spine(addr, i + 1);
    }
    let seeds_in_unspent = (0..n)
        .filter(|i| {
            let id =
                Hash32::hash(&[b"no-growth-idle-block".as_slice(), &i.to_le_bytes()].concat());
            let addr = Node::da_record_id_for_block(&id, 0);
            let note = crate::cover::public_idle_seed_note(addr);
            let mut cm = [0u8; 32];
            cm.copy_from_slice(&note[..32]);
            filed_to_someone(&node, &cm, addr)
        })
        .count();
    let (dropped, kept) = node.sweep_unreferenced_record_bytes();
    let snap_bytes = postcard::to_stdvec(&node.export_snapshot().expect("snapshot"))
        .expect("serialize")
        .len();
    eprintln!(
        "[no-growth] {n} idle blocks: sweep dropped {dropped}, kept {kept}, PERSISTED SNAPSHOT {snap_bytes} B"
    );
    (node.da_entry_census_named(), seeds_in_unspent)
}

/// Is this note FILED TO SOMEONE? That is today's owned/spendable index: `note_target_addr` (cm -> the record its
/// account target was filed at), and the record's own account targets. An ownerless idle seed is filed to nobody.
///
/// ⛔ WHY THIS EXISTS (DB-291 finding, 2026-09-27). After the Z2 round retired `unspent_path_nodes` (09-22), the idle-seed
/// check in `the_node_holds_the_same_state_at_one_span_of_blocks_and_at_three` read `da_record_notes(addr).is_some()`.
/// That accessor answers for every record this node can SERVE, and a cover-only record regenerates from its address by
/// design. So the check counted the open span's held idle records, 4,099 at three spans and 4,101 at five.
/// The pin failed there, and the byte and entry no-growth assertions behind it never ran: a dead guard on the one
/// property the node exists to keep.
#[cfg(test)]
pub fn filed_to_someone(node: &Node, cm: &[u8; 32], addr: u64) -> bool {
    node.note_target_addr.contains_key(cm) || !node.da_load_account_targets(addr).is_empty()
}

/// Drive `n` rows in through the PEER-PAGE path — `adopt_sidecar_row`, the door a kind-5 sidecar page
/// uses — and return the census. This is a different producer of ordinal rows from the fold, and it is
/// the one the first pin missed.
#[cfg(test)]
pub fn census_after_adopted_peer_rows(n: u64) -> Vec<(&'static str, usize, usize)> {
    let mut node = Node::new(genesis_block()).unwrap();
    for i in 1..=n {
        let id = Hash32::hash(&[b"peer-page-row".as_slice(), &i.to_le_bytes()].concat());
        let rid = Node::da_record_id_for_block(&id, 0);
        let _ = node.adopt_sidecar_row(i, rid);
    }
    node.da_entry_census_named()
}

/// ⭐⭐⭐ WHAT AN OBSERVER READS OFF A BLOCK'S SHAPE — the measurement behind
/// `harness::privacy::an_observer_cannot_read_real_activity_off_a_blocks_shape`.
///
/// Builds two blocks on identical nodes, one QUIET (no real payments) and one BUSY (several), and
/// returns each `Block` field's byte length for both. A field whose length differs between them is
/// a field whose length is a readout of how much real activity the block carried — no matter how
/// well its CONTENT is sealed.
pub fn block_field_sizes_for_activity(
) -> Vec<std::collections::BTreeMap<String, usize>> {
    activity_probe_blocks().0
}

/// The same three blocks [`block_field_sizes_for_activity`] weighs — `[quiet, quiet twin, busy]` — kept whole, plus
/// a SECOND block laid by the busy producer right after its busy one (None if it could not lay one). The privacy
/// pins that read CONTENT and LINKAGE off the wire need the blocks themselves, not their byte lengths.
pub fn blocks_for_activity() -> ([crate::block::Block; 3], Option<crate::block::Block>) {
    let (_, blocks, next, _) = activity_probe_blocks();
    (blocks, next)
}

/// The first quiet probe block and the node that laid it — so a pin can read what that node SERVES
/// (`notes_page_budgeted`, the `/get_pq_notes` page) beside what the block's wire carries.
pub fn quiet_block_and_its_producer() -> (crate::block::Block, Node) {
    let (_, [q1, _, _], _, producer) = activity_probe_blocks();
    (q1, producer)
}

#[allow(clippy::type_complexity)]
fn activity_probe_blocks() -> (
    Vec<std::collections::BTreeMap<String, usize>>,
    [crate::block::Block; 3],
    Option<crate::block::Block>,
    Node,
) {
    // ⭐ §RF-3 (2026-10-25): PAST RING COMPLETION. Since 4d490af a producer whose anchor ring is incomplete defers
    // every spend, so a never-folded node's block is not the shape a live producer lays — the probe measured a
    // pre-ring block and read the deferral's absence as a count. Fold depth 0 completes the ring on a node's first
    // block; every block weighed below is laid on a complete ring.
    let node = || {
        let mut n = testnet_party_with_fold_depth(0);
        n.arm_template_double_for_test();
        n
    };
    let next_ts = |n: &Node| {
        n.dag().get(&n.selected_tip().expect("tip")).expect("hdr").header.timestamp + n.params().target_spacing_ms
    };
    let sizes = |b: &crate::block::Block| {
        let mut m = std::collections::BTreeMap::new();
        m.insert("header".to_string(), postcard::to_allocvec(&b.header).map(|v| v.len()).unwrap_or(0));
        // The header's only variable-width fields, so a header that moves names the field that moved.
        let h = &b.header;
        eprintln!(
            "[privacy]   header varints: parents {} · timestamp {} · nonce {} · work {} · version {}",
            h.parents.len(),
            postcard::to_allocvec(&h.timestamp).expect("a u64 encodes").len(),
            postcard::to_allocvec(&h.nonce).expect("a u64 encodes").len(),
            postcard::to_allocvec(&h.work).expect("a u128 encodes").len(),
            postcard::to_allocvec(&h.version).expect("a u32 encodes").len(),
        );
        m.insert("tx_ids".to_string(), b.tx_ids.len() * 32);
        m.insert("pow_proof".to_string(), b.pow_proof.len());
        m.insert(
            "note_transition".to_string(),
            b.note_transition.as_ref().map_or(0, |n| n.agg.len() + n.tuples.len()),
        );
        m.insert(
            "nullifier_proof".to_string(),
            postcard::to_allocvec(&b.nullifier_proof).map(|v| v.len()).unwrap_or(0),
        );
        // ⛔⛔⛔ `cover_transition` WAS DECLARED A LEAK AND NEVER MEASURED. The privacy census guards
        // that every public Block field is DECLARED (`every_public_block_field_is_in_the_census`) —
        // nothing guarded that it is PROBED. So this field sat in SURFACES as
        // `Shape::TracksActivity("presence separates a spending block from a quiet one")` while the
        // measurement that decides shape could not see it at all: 13 public fields on `Block`, 12 in
        // this map. A declared leak nobody measures is indistinguishable from a closed one, in both
        // directions — `pow_proof` was declared leaking the same way and MEASURES CONSTANT (32·32·32).
        // SHAPE is measured, never declared; that rule needs every field on the bench.
        m.insert(
            "cover_transition".to_string(),
            b.cover_transition
                .as_ref()
                .map_or(0, |c| postcard::to_allocvec(c).map(|v| v.len()).unwrap_or(0)),
        );
        m.insert(
            "member_transition".to_string(),
            b.member_transition.as_ref().map_or(0, |t| t.agg.len() + t.tuples.len()),
        );
        // ⛔⛔⛔ MEASURE THE WIRE, NOT THE STRUCT. The leak is what an observer RECEIVES, and since
        // DB-165 `output_notes` and `credit_set` are `#[serde(skip)]`: they still exist in memory
        // (300+ readers) and no longer travel. Measuring `b.output_notes.len()` would report the
        // local copy and call a closed surface open — a census that measures the wrong side of the
        // wire is worse than none, because it looks like evidence.
        m.insert(
            "output_notes".to_string(),
            postcard::to_allocvec(b).map(|w| w.len()).unwrap_or(0)
                - postcard::to_allocvec(&{
                    let mut z = b.clone();
                    z.output_notes.clear();
                    z
                })
                .map(|w| w.len())
                .unwrap_or(0),
        );
        // §20.2 (2026-10-28, lane funds): the record's cover key is `#[serde(skip)]` like the payload it keys — it
        // rides the LedgerRecord lane beside the body, never the block. Measured the same way as `output_notes`: the
        // block's wire with and without the field.
        // ROOT-LAYER: the probe is the one place every block field's WIRE size is produced for the census (the
        //   two census pins read this map, never a declaration); a field the probe cannot see carries whatever its
        //   SURFACES row claims, forever.
        // MEASURED: before — `every_public_block_field_is_actually_measured_by_the_shape_probe` RED "1 PUBLIC BLOCK
        //   FIELD(S) ARE DECLARED BUT NEVER MEASURED: [\"cover_key\"]" (privacy-118.log); after — the field reads
        //   0 · 0 · 0 B (the wire with the key equals the wire without it), the run of this landing.
        // MUST-STAY-GREEN: `an_observer_cannot_read_real_activity_off_a_blocks_shape` (a 0 B field is Constant),
        //   `a_quiet_blocks_cover_secret_is_not_regenerable_from_the_served_stream` (the key's bytes are absent from the
        //   wire — the same fact, asserted on the bytes).
        m.insert(
            "cover_key".to_string(),
            postcard::to_allocvec(b).map(|w| w.len()).unwrap_or(0)
                - postcard::to_allocvec(&{
                    let mut z = b.clone();
                    z.cover_key = None;
                    z
                })
                .map(|w| w.len())
                .unwrap_or(0),
        );
        // §22b (2026-10-28, lane funds): the wide objects ride the gossip envelope beside the body, `#[serde(skip)]` on the
        // block. A probe block carries no wide credit, so an empty field would read 0 whatever the skip did; the probe
        // therefore HOLDS a 1-KiB object (the shape a wide bond/attest carriage takes) and weighs the wire with it
        // against the wire without it — the skip measured with bytes present to leak, as `cover_key` is.
        m.insert(
            "wide_objects".to_string(),
            postcard::to_allocvec(&{
                let mut z = b.clone();
                z.wide_objects = vec![vec![0xA5; 1024]];
                z
            })
            .map(|w| w.len())
            .unwrap_or(0)
                - postcard::to_allocvec(&{
                    let mut z = b.clone();
                    z.wide_objects.clear();
                    z
                })
                .map(|w| w.len())
                .unwrap_or(0),
        );
        // DB-165: the constant-width carrier, on the bench beside the field it replaces — so the
        // census MEASURES the claim rather than taking it from a SURFACES declaration.
        m.insert("note_commitments".to_string(), b.note_commitments.len());
        m.insert("oli_tags".to_string(), b.oli_tags.len());
        m.insert("account_targets".to_string(), b.account_targets.len());
        m.insert("bond_set".to_string(), b.bond_set.len());
        m.insert("dir_set".to_string(), b.dir_set.len());
        m.insert("letter_set".to_string(), b.letter_set.len());
        m.insert(
            "credit_set".to_string(),
            postcard::to_allocvec(b).map(|w| w.len()).unwrap_or(0)
                - postcard::to_allocvec(&{
                    let mut z = b.clone();
                    z.credit_set.clear();
                    z
                })
                .map(|w| w.len())
                .unwrap_or(0),
        );
        m
    };
    // ⭐⭐⭐ THE CONTROL IS THE WHOLE INSTRUMENT. A field whose length wobbles between two IDENTICAL
    // quiet blocks is wobbling on its own — a PoW nonce is a different length on every solve — and
    // that is NOISE, not a readout. A leak is a field that is STABLE across two quiet blocks and
    // then MOVES for a busy one. Without the control, noise reads as a leak and the census learns
    // to ignore itself.
    let quiet_block = || {
        let mut n = node();
        let ts = next_ts(&n);
        n.produce(ts, Hash32::hash(b"ring-f0"), Hash32::hash(b"ring-m0")).expect("block 0 completes the ring");
        assert!(n.anchor_ring_is_complete(), "CALIBRATION: the quiet producer's ring is complete");
        let ts = next_ts(&n);
        let b = n.produce(ts, Hash32::hash(b"fr"), Hash32::hash(b"mc")).expect("quiet block");
        (b, n)
    };
    let (q1, quiet_producer) = quiet_block();
    let (q2, _) = quiet_block();
    // BUSY: the same node shape, carrying several real payments AND real output notes.
    let mut busy = node();
    // ⭐ §RF-3 (2026-10-25): AND ONE STATED SPEND, HONEST ON A COMPLETE RING — funded, folded and anchored in this
    // node's own ring (`honest_spend_tx_for_test`), laid FIRST so its funding block does not take the credits staged
    // below. A fabricated input's invented ring root is no anchor of this chain, so a complete-ring producer never
    // states it; the probe must weigh the spend a live producer lays.
    let spend = honest_spend_tx_for_test(&mut busy, &mut [], 0x9b5);
    let sid = spend.id;
    assert!(busy.anchor_ring_is_complete(), "CALIBRATION: the busy producer's ring is complete");
    let need = busy.mempool().required_stamp_bits();
    for i in 0..5u32 {
        let tag = format!("privacy-busy-{i}");
        let tx = grind_tx(tag.as_bytes(), 1_000, vec![canon_nf_for_test(tag.as_bytes())], need);
        busy.ingest_tx_unverified(tx).expect("pooled");
        let note: Vec<u8> = {
            let cm = crate::spend_frontier::leaf_to_cm_bytes(
                usdm_decider::poseidon2_compress::lanes_of(&[0xc4ed, i as u64, 0, 0]),
            );
            let mut v = vec![0u8; crate::cover::PQ_NOTE_BYTES];
            v[..32].copy_from_slice(&cm);
            for k in 32..v.len() { v[k] = ((k as u32 * 7 + i * 31) % 251) as u8; }
            v
        };
        busy.stage_credit_note(note.clone());
        // ⭐ AND THE JUSTIFICATION FOR IT (§BA). The busy fixture must exercise `credit_set` or the
        // shape gate reads 0 bytes on every block and calls the field "constant" — a claim nothing
        // tested. The SAME blind spot the weld hit at n=1: a surface that is never exercised cannot
        // contradict its own declaration, so a vacuous pass looks identical to a real one.
        busy.stage_credit_justifier(
            crate::bridge_credit_tx::BridgeCreditTx {
                deposit_id: [i as u8; 32],
                asset_tag: usdm_decider::whir_rec_block::USDM_ASSET_TAG,
                amount: 1_000,
                note,
                owner_clue: Vec::new(),
                attestors: Vec::new(),
            }
            .wire(),
        );
    }
    busy.ingest_tx_unverified(spend).expect("the busy producer pools its stated spend");
    // ⭐ §RF-3 group A (2026-10-24): AND ONE BOND-LANE OBJECT, ONE DIRECTORY SIGN-UP. `bond_set` and `dir_set` sat at
    // 0 · 0 · 0 — UNPROVEN, while SURFACES called them "Constant 0 B". The unbond is the `unbond_tx::wire` shape (an
    // ML-DSA-65 key + signature + the returned note's OLI clue); the sign-up is the db274 recipe (an ML-DSA-signed
    // @username). Both are public acts by design; the probe now weighs what their presence publishes.
    {
        let (pk, sk) = crate::pqauth::ml_dsa_keypair();
        let clue = crate::unbond_tx::unbond_clue_for_test(&[0x37u8; 32], b"privacy-busy-unbond");
        let h = crate::unbond_tx::UnbondHeader {
            owner_clue_digest: crate::oli::owner_clue_digest(&clue),
            bond_instance: [0x37u8; 32],
            nonce: [0x38u8; 32],
        };
        let sig = crate::pqauth::ml_dsa_sign(b"privacy-busy-unbond", &sk).expect("the validator signs");
        let blob = crate::unbond_tx::wire(&h, &pk, &sig, &clue).expect("the unbond encodes");
        let tx = grind_tx(&blob, 0, vec![canon_nf_for_test(b"privacy-busy-unbond")], need);
        busy.ingest_tx_unverified(tx).expect("the busy producer pools its unbond");
    }
    let ts = next_ts(&busy);
    let b = busy.produce(ts, Hash32::hash(b"fr"), Hash32::hash(b"mc")).expect("busy block");
    assert!(b.tx_ids.contains(&sid), "CALIBRATION: the busy block lays its honest spend — else the spend is unweighed");
    assert!(!b.bond_set.is_empty(), "CALIBRATION: the busy block carries its unbond — else bond_set stays unexercised");
    // audit F15: the directory sidecar carries nothing any more (an entry is a paid object in the object lane), so on a busy
    // block as on an idle one it is exactly the constant cover pad
    assert_eq!(b.dir_set.len(), crate::block::SIDECAR_PADDED_BYTES, "CALIBRATION: the directory sidecar is the constant pad");
    // `output_notes` is serde-skipped (DB-165): its wire reading is 0 by construction. The busy block must HOLD local
    // notes, or a 0 on the wire is the empty-field vacuum, not the skip it claims to measure.
    assert!(
        !b.output_notes.is_empty(),
        "CALIBRATION: the busy block holds local output notes — so 0 on the wire measures the serde skip"
    );
    assert!(
        b.note_transition.is_some(),
        "CALIBRATION: the busy block STATES its spend — otherwise the spend surfaces stay unexercised"
    );
    // §18 (2026-10-28): the cover transition is RETIRED — the busy block states its constant-width tags as its spend's 16
    // ledger rows (head + 15 tails), chained by the tag ledger; the field is `None` on every block (0 B, measured here too).
    // DOUBLE-NO-TAG-STATEMENT (2026-12-08): the ledger carries NO tag statement in either form, as production since 11-16 (V2: the
    // tag rule is native at the block door, `spend_evidence`); this calibration had pinned the double's drift from it
    assert!(
        b.cover_transition.is_none() && b.note_transition.as_ref().is_some_and(|n| n.tag_agg.is_empty()),
        "CALIBRATION: the busy block carries NO cover transition and its ledger NO separate tag proof (V2, as production)"
    );
    let weighed = vec![sizes(&q1), sizes(&q2), sizes(&b)];
    let ts2 = next_ts(&busy);
    let next = busy.produce(ts2, Hash32::hash(b"fr"), Hash32::hash(b"mc"));
    (weighed, [q1, q2, b], next, quiet_producer)
}


/// ⛔⛔⛔ THIS PIN HAD NO `#[test]` ATTRIBUTE AND HAD NEVER RUN — cited in three places in this file
/// as "the no-growth PROOF ... which still passes". A test that is not registered cannot pass and
/// cannot fail; it is the purest form of the escape this project bans. Registered 2026-09-04, together
/// with rewriting its body to drive the REAL record path (it drove `record_note_payload`, which stages
/// notes and records nothing).
/// Per-field serialized sizes of a node's snapshot — the attribution a slope needs to name its source.
#[cfg(test)]
pub fn snapshot_field_sizes(n: &Node) -> Vec<(String, usize)> {
    // ⛔ EVERY FIELD OF THE SNAPSHOT, BY EXHAUSTIVE DESTRUCTURE (G3, lane a 2026-10-23): the list used to name 14 of
    // 59 fields, so the G3 pin's 32,338 B/block slope summed to 1,175 B/block in its own table — the field that grows
    // was outside the universe the attribution scans. The destructure has no `..`: a field added to `NodeSnapshot`
    // without a row here does not compile.
    let crate::persist::NodeSnapshot {
        join: _,
        schema,
        genesis_commit,
        tip_block,
        blue_work,
        blue_score,
        height,
        bond_locked,
        bond_height,
        bonded_validators,
        finality_validators,
        custody_seat_active_from,
        finality_seat_active_from,
        departed_custody_seats,
        departed_finality_seats,
        finality_voted_epochs,
        slashed_validators,
        slashed_bond_burned,
        validator_bond_commit,
        validator_custody,
        spend_frontier,
        root_history,
        circulating_records,
        record_cover_keys,
        record_refused,
        letter_columns,
        nf_fold_seq,
        account_acc,
        membership_acc,
        membership_tip_prev,
        membership_tip_root,
        da_top,
        da_base,
        served_seq,
        stake_frontier,
        nf_blocks,
        nf_leaves,
        sparse_acc_root,
        nf_cover_conf_acc,
        dsol_registry_peaks,
        dsol_registry_count,
        peg,
        l2_state_root,
        params,
        chain_id,
        fold_chain_tip,
        fold_chain_ordinal,
        nf_unspent_acc,
        fold_carry,
        sidecar_cursor,
        letter_acc,
        chain_cert,
        da_macc_steps,
        da_macc_first,
        da_leaf_starts,
        spine_frontiers,
        certified_anchor_row,
        anchor_body,
        resting_orders,
        fold_checkpoint,
        synced,
        folded_floor,
        da_samples,
        body_catchup,
        ladder_spans,
        dag_window_span,
        seat_words,
        provisional_records,
        coordinate_rows,
        dag_shells,
        unwindowed_tags,
        dag_unlinked,
        validator_kem_eks,
        custody_seat_numbers,
        ion_cache,
        validator_vote_keys,
    } = n.export_snapshot().expect("snapshot");
    // A field the snapshot writes through its own `serde(with)` is measured in that on-disk form, never the bare value.
    let da_macc_steps_disk = crate::persist::macc_steps_fixed::disk_len(&da_macc_steps);
    macro_rules! rows {
        ($($f:ident),*) => { vec![$((stringify!($f).to_string(), postcard::to_stdvec(&$f).map_or(0, |v| v.len()))),*] };
    }
    let mut out = rows!(
        schema,
        genesis_commit,
        tip_block,
        blue_work,
        blue_score,
        height,
        bond_locked,
        bond_height,
        bonded_validators,
        finality_validators,
        custody_seat_active_from,
        finality_seat_active_from,
        departed_custody_seats,
        departed_finality_seats,
        finality_voted_epochs,
        slashed_validators,
        slashed_bond_burned,
        validator_bond_commit,
        validator_custody,
        spend_frontier,
        root_history,
        circulating_records,
        record_cover_keys,
        record_refused,
        letter_columns,
        nf_fold_seq,
        account_acc,
        membership_acc,
        membership_tip_prev,
        membership_tip_root,
        da_top,
        da_base,
        served_seq,
        stake_frontier,
        nf_blocks,
        nf_leaves,
        sparse_acc_root,
        nf_cover_conf_acc,
        dsol_registry_peaks,
        dsol_registry_count,
        peg,
        l2_state_root,
        params,
        chain_id,
        fold_chain_tip,
        fold_chain_ordinal,
        nf_unspent_acc,
        fold_carry,
        sidecar_cursor,
        letter_acc,
        chain_cert,
        da_macc_steps,
        da_macc_first,
        da_leaf_starts,
        spine_frontiers,
        certified_anchor_row,
        anchor_body,
        resting_orders,
        fold_checkpoint,
        synced,
        folded_floor,
        da_samples,
        body_catchup,
        ladder_spans,
        dag_window_span,
        seat_words,
        provisional_records,
        coordinate_rows,
        dag_shells,
        unwindowed_tags,
        dag_unlinked,
        validator_kem_eks,
        custody_seat_numbers,
        ion_cache,
        validator_vote_keys
    );
    if let Some(row) = out.iter_mut().find(|(n, _)| n == "da_macc_steps") {
        row.1 = da_macc_steps_disk;
    }
    out
}

/// The canonical 32-byte → root-limbs decode the retired node adopt used (`cm_bytes_to_root`), kept OUT of the seq1
/// pin's body: that pin moves no value, and the decode's module path in its text reads as a spend to
/// `test_standard`'s syntactic two-party census.
pub fn seq1_root_limbs(b: &[u8; 32]) -> Option<crate::spend_frontier::Digest4> {
    crate::spend_frontier::cm_bytes_to_root(b)
}

/// ⛔ A-F107 (lane speed5, 2026-11-19): one key's votes for blocks that never arrive cannot evict another voter's honest early
/// vote from the deferred-vote pool. RED on the shared bound (highest heights evicted first): the attacker's 5,000 deferred votes
/// filled the 4,096 rows and the honest vote at the tip — the highest key — left at once.
#[test]
fn af107_one_keys_deferred_votes_cannot_evict_an_honest_early_vote() {
    use crate::validator::VoteCert;
    let mut n = Node::new(genesis_block()).unwrap();
    let attacker = vec![0xA7u8; 64];
    for h in 1..=5_000u64 {
        let block = crate::hash::Hash32::hash(&[b"af107-invented".as_slice(), &h.to_le_bytes()].concat());
        n.defer_vote_awaiting_block(VoteCert { pubkey: attacker.clone(), block, height: h, sig: Vec::new() });
    }
    let honest = vec![0x0Bu8; 64];
    let tip_block = crate::hash::Hash32::hash(b"af107-honest-tip");
    n.defer_vote_awaiting_block(VoteCert { pubkey: honest.clone(), block: tip_block, height: 5_100, sig: Vec::new() });
    let honest_id = crate::pqauth::pubkey_id(&honest);
    let attacker_id = crate::pqauth::pubkey_id(&attacker);
    assert!(n.deferred_votes.contains_key(&(5_100, honest_id)), "⛔ A-F107: the honest early vote was evicted by one key's invented votes");
    let held = n.deferred_votes.keys().filter(|(_, v)| *v == attacker_id).count();
    assert!(held <= crate::node::FINALITY_DEFERRED_PER_VOTER, "⛔ A-F107: one key holds {held} deferred votes");
    assert!(n.deferred_votes.keys().filter(|(_, v)| *v == attacker_id).all(|(h, _)| *h > 5_000 - crate::node::FINALITY_DEFERRED_PER_VOTER as u64), "a voter keeps its HIGHEST heights");
}

/// ⛔ A-F108 (lane speed5, 2026-11-19): an eclipsed minority that paces itself back up still reads DEGRADED. The window the
/// netsim eclipse measured on main 7023c4b8: rate ~0.68 of target, difficulty fallen 3.33× (both under the old arms' lines:
/// rate floor 0.443, work clamp 4), hash share 0.20. RED on the two-arm verdict; the honest origin's window stays trusted.
#[test]
fn af108_an_eclipse_that_paces_itself_back_up_still_reads_degraded() {
    let target = 1_000u64;
    // newest first: (timestamp ms, difficulty, blue score) — 15 blocks in 22.5 s at 1 s target, difficulty 1000 → 300
    let eclipsed: Vec<crate::dag::DaaSample> = (0..16u64)
        .map(|i| ((15 - i) * 1_500, 300u128 + (1_000 - 300) * i as u128 / 15, 15 - i))
        .collect();
    let v = Node::view_quality_of(&eclipsed, target, 16);
    assert!(v.rate_ratio_x1000 > Node::view_rate_floor_x1000(16) as u64, "CALIBRATION: the rate arm alone does not fire: {v:?}");
    assert!(v.work_ratio_x1000 < 4_000, "CALIBRATION: the work arm alone does not fire: {v:?}");
    assert!(v.degraded, "⛔ A-F108: an eclipsed set at 0.68 of the rate with its difficulty fallen 3.3x read trusted: {v:?}");
    // the honest origin's window: rate ~1.05, difficulty steady — trusted
    let honest: Vec<crate::dag::DaaSample> = (0..16u64).map(|i| ((15 - i) * 952, 1_000u128 + i as u128 * 7, 15 - i)).collect();
    let h = Node::view_quality_of(&honest, target, 16);
    assert!(!h.degraded, "the honest window must stay trusted: {h:?}");
}

/// ⛔ A-F109 (lane speed5, 2026-11-19): a chain younger than one DAA window is not degraded because its difficulty is still
/// falling from the bootstrap value. The window the netsim eclipse fixture measured on its honest origin at t = 40 s (lane
/// 1a707384): 5 samples, rate 0.733, difficulty fallen 1.777× (hash 0.41, under the 5-sample floor 0.625) — RED on A-F108's verdict.
#[test]
fn af109_a_young_chains_falling_difficulty_does_not_read_degraded() {
    let target = 1_000u64;
    // newest first: 5 samples, 4 blue blocks in 6 s (rate 0.667 over the 5-sample floor 0.625), difficulty 1777 → 1000 (hash 0.375)
    let young: Vec<crate::dag::DaaSample> = (0..5u64).map(|i| ((4 - i) * 1_500, 1_000u128 + 777 * i as u128 / 4, 5 - i)).collect();
    let v = Node::view_quality_of(&young, target, 16);
    assert!(v.rate_ratio_x1000 > Node::view_rate_floor_x1000(5) as u64 && v.work_ratio_x1000 < 4_000, "CALIBRATION: {v:?}");
    assert!(!v.degraded, "⛔ A-F109: an honest chain inside its first DAA window read degraded: {v:?}");
    // the same shape over a FULL window is still judged by the hash arm (A-F108 holds)
    let full: Vec<crate::dag::DaaSample> = (0..16u64).map(|i| ((15 - i) * 1_364, 1_000u128 + 2_500 * i as u128 / 15, 100 - i)).collect();
    assert!(Node::view_quality_of(&full, target, 16).degraded, "a full window whose hash fell is still degraded");
}

/// ⭐ SOLSTICE V3 WIDTH D4 — `chain_timing`'s width rule takes no dependency, so its constants are pinned to the node's here: a
/// note's bytes, the custody replication, and today's block as the floor.
#[test]
fn v3_the_width_rules_constants_are_the_nodes() {
    assert_eq!(usdm_ledger::chain_timing::WIDTH_NOTE_BYTES as usize, crate::faucet::PAIR_NOTE_BYTES);
    // ⛔ A-F129: a part's frame is the bytes the code lays for it (census S-PART-FRAME reads this line)
    assert_eq!(
        usdm_ledger::chain_timing::PART_FRAME_BYTES as usize,
        crate::cover::PAIR_LANE_BYTES
            + crate::cover::BLOCK_FIXED_NULLIFIER_COUNT * 32
            + crate::block::OLI_TAGS_PADDED_BYTES
            + crate::note_transition::LEDGER_LIST_WIRE_BYTES
            + usdm_ledger::chain_timing::LEDGER_PROOF_BYTES as usize,
        "⛔ A-F129: chain_timing's part frame is not what a part lays"
    );
    assert_eq!(usdm_ledger::chain_timing::LEDGER_PROOF_BYTES as usize, crate::block::AGG_DIGEST_FORM_BYTES, "⛔ SC8-L2: a part's proof rides as its digest form");
    assert_eq!(usdm_ledger::chain_timing::WIDTH_CONTACT_BYTES as usize, crate::cover::BLOCK_FIXED_NOTE_COUNT * crate::cover::PQ_NOTE_BYTES);
    assert_eq!(usdm_ledger::chain_timing::WIDTH_REPLICATION, u64::from(crate::node::Node::NF_SHARD_REPLICATION));
    assert_eq!(usdm_ledger::chain_timing::WIDTH_FLOOR as usize, crate::cover::BLOCK_FIXED_TX_COUNT);
}

/// ⭐⭐⭐ FINALITY BY WORK PIN (docs/LIVE-FINALITY-AND-FOLD-WEDGE-DEEP-AUDIT-20261125.md, user 2026-11-25: "replace it with something
/// faster and better that doesnt rely on votes") — FINALITY MOVES WITH THE CHAIN, NO VOTER, NEVER ABOVE THE FOLD: a lone node with no
/// bonded voter producing and folding 60 blocks reports a finalized height that (1) is above 0 once the chain is FINAL_DEPTH steps
/// long, (2) never falls, (3) is never above the fold cursor, and (4) is the floor of its fork choice. RED before: the vote tally read 0
/// for ever on a chain whose voters could not form 2/3 (the live testnet, 649 of 649 probes).
#[test]
fn work_finality_moves_with_the_chain_with_no_voter_and_never_above_the_fold() {
    let mut a = testnet_party_folding_at_tip();
    let step = a.params().target_spacing_ms.max(1);
    let mut ts = 5_000u64;
    let mut last = 0u64;
    for i in 0..60u64 {
        ts += step;
        a.produce(ts, Hash32::hash(&i.to_le_bytes()), Hash32::hash(b"work-final")).expect("produces");
        let _ = a.fold_canonical_records();
        let f = a.finalized_height();
        assert!(f >= last, "⛔ the finalized height fell: {last} → {f}");
        assert!(f <= a.fold_cursor_blue(), "⛔ final {f} above the fold cursor {}", a.fold_cursor_blue());
        last = f;
    }
    assert!(last > 0, "⛔ no block final after 60 blocks with no voter (FINAL_DEPTH {})", super::FINAL_DEPTH);
    // ⭐⭐⭐ two figures: the fork choice floors at the DEEP final block, and the fast figure users read is never below it
    assert_eq!(a.relay.dag().finality_floor(), a.floor_final_block(), "⛔ the fork choice does not floor at the deep final block");
    let floor_h = a.floor_final_block().and_then(|b| a.relay.dag().get(&b).map(|n| n.blue_score)).unwrap_or(0);
    assert!(a.finalized_height() >= floor_h, "⛔ the user-facing final {} sits below the no-reorg floor {floor_h}", a.finalized_height());
}

/// The SAT rewards a block carries, decoded from its sealed credit set (satoshi_pins.rs `rewards_in`'s reading).
fn af133_rewards_in(blk: &Block) -> u64 {
    crate::block::credit_set_iter(&blk.credit_set, crate::block::credit_seal_key(&blk.header, blk.cover_key.as_ref()).as_ref(), &blk.wide_objects)
        .expect("the block's credit set parses")
        .iter()
        .filter_map(|o| match crate::chain_object::unframe(o) {
            Some((crate::chain_object::Class::SatoshiReward, p)) => crate::satoshi::SatoshiRewardTx::decode(p).map(|r| r.amount),
            _ => None,
        })
        .sum()
}

/// ⭐ A-F133 (docs/SAT-ECONOMICS-DEEP-AUDIT-20261123.md E1; fix 21ae2d8fe, which carried no test) — A RED BLOCK EARNS NOTHING.
/// Two parties produce apart at K = 2 (DAG width 2): node A lays four blocks, node B three. A grafts B's side chain and lays the
/// block that merges both; the losing side's blocks are RED members of that block's mergeset (which side loses is GHOSTDAG's
/// choice, read from the block's own colouring). A THIRD node C, fed the fixture's eight blocks through the production graft door
/// alone, must hold exactly the BLUE blocks' SAT rewards and nothing of the red ones', though each red block carries a reward of its
/// own: parallel blocks the DAA does not count mint nothing (BORROWED: Kaspa, red blocks receive no subsidy); and A, whose own fold
/// went through the merge, holds the same. The miner payout rides the same `fold_red_now` gate (ingest.rs apply_miner_payout_at_fold).
#[test]
fn af133_a_red_blocks_sat_reward_is_refused_at_the_fold_and_the_merging_blocks_own_is_credited() {
    let mut p = crate::params::ChainParams::default();
    p.record_fold_depth = 0;
    p.governance_set_dag_width(2).expect("width 2: K = 2");
    let mut node_a = testnet_party_with_params(p.clone());
    let mut node_b = testnet_party_with_params(p.clone());
    let mut node_c = testnet_party_with_params(p);
    let mut ts = 5_000u64;
    let a0 = node_a.peg().sat_issued();
    let mut main = Vec::new();
    for i in 0..4u8 {
        ts += 1_000;
        main.push(node_a.produce(ts, Hash32::hash(&[b'a', i]), Hash32::hash(b"af133-mc-a")).expect("A lays a block"));
    }
    let mut side = Vec::new();
    for i in 0..3u8 {
        ts += 1_000;
        side.push(node_b.produce(ts, Hash32::hash(&[b'b', i]), Hash32::hash(b"af133-mc-b")).expect("B lays a block apart"));
    }
    for blk in &side {
        ts += 10;
        assert!(matches!(node_a.ingest_block(blk.clone(), ts), crate::relay::RelayOutcome::Added(_)), "A grafts B's side chain");
    }
    let _ = node_a.fold_canonical_records();
    ts += 1_000;
    let merge = node_a.produce(ts, Hash32::hash(b"af133-merge"), Hash32::hash(b"af133-mc-a")).expect("A lays the merging block");
    assert!(merge.header.parents.len() > 1, "PRECONDITION: A's block merges both tips (parents {})", merge.header.parents.len());
    // WHICH side is red is GHOSTDAG's choice (the selected parent maximises (blue_work, id)), read from the merging block's own
    // colouring, never assumed (MEASURED 07:57 on 5daae00bd: the first form assumed A's side won and B's lost, and it did not)
    let gd = node_a.relay.dag().ghostdag_data(&merge.header.parents);
    let reds = gd.mergeset_reds.clone();
    let all: Vec<&Block> = main.iter().chain(side.iter()).chain(std::iter::once(&merge)).collect();
    assert!(
        !reds.is_empty() && reds.iter().all(|r| all.iter().any(|b| b.id() == *r)),
        "PRECONDITION: the merging block colours some of the fixture's blocks RED at K = 2 ({} red)",
        reds.len()
    );
    let red_carried: u64 = all.iter().filter(|b| reds.contains(&b.id())).map(|b| af133_rewards_in(b)).sum();
    let blue_carried: u64 = all.iter().filter(|b| !reds.contains(&b.id())).map(|b| af133_rewards_in(b)).sum();
    assert!(red_carried > 0 && blue_carried > 0, "CALIBRATION: red and blue blocks alike carry SAT rewards of their own (else a refusal shows nothing)");
    // the PEER C: grafts the eight blocks, the WINNING side first (so its fold never has to rewind), then folds; it must hold the blue
    // blocks' rewards and nothing of the red ones'
    let c0 = node_c.peg().sat_issued();
    let winner_first: Vec<&Block> = {
        let sp_on_main = main.iter().any(|b| b.id() == gd.selected_parent);
        let (w, l) = if sp_on_main { (&main, &side) } else { (&side, &main) };
        w.iter().chain(l.iter()).chain(std::iter::once(&merge)).collect()
    };
    for blk in winner_first {
        ts += 10;
        assert!(matches!(node_c.ingest_block(blk.clone(), ts), crate::relay::RelayOutcome::Added(_)), "C grafts the fixture's blocks");
    }
    for _ in 0..6 {
        let _ = node_c.fold_canonical_records();
    }
    let mut c_reds = node_c.relay.dag().ghostdag_data(&merge.header.parents).mergeset_reds;
    let mut a_reds = reds.clone();
    c_reds.sort_by(|x, y| x.0.cmp(&y.0));
    a_reds.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(c_reds, a_reds, "PRECONDITION: the peer colours the same blocks red");
    let held = node_c.peg().sat_issued() - c0;
    // MEASURED (08:18, the first run of this form): the peer held one reward; these numbers say how far each fold got
    eprintln!(
        "[af133] reds {} of {} blocks · rewards each {:?} · red {red_carried} blue {blue_carried} · C held {held} (served_seq {}, fold cursor {}) · A held {} (served_seq {}, fold cursor {})",
        reds.len(),
        all.len(),
        all.iter().map(|b| af133_rewards_in(b)).collect::<Vec<_>>(),
        node_c.served_seq,
        node_c.fold_cursor_blue(),
        node_a.peg().sat_issued() - a0,
        node_a.served_seq,
        node_a.fold_cursor_blue()
    );
    assert_ne!(held, blue_carried + red_carried, "⛔ A-F133: the peer credited the RED blocks' rewards ({red_carried} SAT units) beside the blue ones'");
    assert_eq!(held, blue_carried, "⛔ A-F133: the peer holds {held}, not exactly the blue blocks' rewards {blue_carried} (reds carried {red_carried})");
    // and the merging node, once its own fold settles, holds the same
    for _ in 0..6 {
        let _ = node_a.fold_canonical_records();
    }
    let a_held = node_a.peg().sat_issued() - a0;
    assert_eq!(a_held, held, "⛔ the merging node (its fold went through the merge on its own path) holds {a_held}, the peer {held}");
}

/// ⭐ A-F244 (docs/XMR-DEPOSIT-RECLAIM-DEEP-AUDIT-20261207.md) — A CUSTODIAN HOLDS A DEPOSIT'S MINT BACK ONLY FOR ITS DEPOSITOR'S OWN
/// RECLAIM: the reclaim travels under `reclaim_request_id(D, s)` and maps to `D` only through the depositor's seed secret `s`, so a
/// request under any other id — the mint's own, one made with another secret, one this custodian has not opened, or one already
/// settled — holds nothing back (`Node::reclaim_held_for`, read before the custodian proposes or signs a mint). Seen red: with the
/// reclaim's secret opened the deposit's mint is held; every other slot leaves it free.
#[test]
fn af244_a_custodian_holds_a_deposits_mint_back_only_for_the_depositors_own_open_reclaim() {
    use crate::peg_attest::{reclaim_request_id, refund_bound_blind, PegRequestSlot, RefundLeg, RequestSecret, PEG_REQUEST_IN};
    let mut n = dd_node();
    let address = "4".repeat(95);
    let did = crate::peg::deposit_id_for_reserve_address(&address);
    let refund = RefundLeg { s: [0x5a; 32], refund_to: "8".repeat(95), release_atomic: 1 };
    let secret = RequestSecret {
        value_a: 0,
        value_b: 0,
        address: address.clone(),
        owner_clue: vec![7u8; 16],
        d_blind: refund_bound_blind(&refund.s, &refund.refund_to),
        pay_after: 0,
        slot_tag: [0u8; 32],
        sweep: None,
        refund: Some(refund.clone()),
    };
    let slot = |id: [u8; 32], secret: Option<RequestSecret>, done: bool| PegRequestSlot {
        kind: PEG_REQUEST_IN,
        asset_id: 0,
        id,
        own: false,
        request: None,
        secret,
        first_seen_ms: 0,
        last_broadcast_ms: 0,
        last_action_ms: 0,
        proposed: false,
        publish_after_ms: None,
        done,
        relay_after_ms: 0,
        seen_ids: Vec::new(),
        own_secret: None,
        own_vault: None,
    };
    let r_id = reclaim_request_id(&did, &refund.s);
    assert!(!n.reclaim_held_for(&did), "CALIBRATION: no slot holds nothing back");
    n.peg_requests.insert([1; 32], slot(did, Some(RequestSecret { refund: None, ..secret.clone() }), false));
    assert!(!n.reclaim_held_for(&did), "the deposit's own mint request is not a reclaim of it");
    n.peg_requests.insert([2; 32], slot(r_id, None, false));
    assert!(!n.reclaim_held_for(&did), "a reclaim this custodian has not opened maps to nothing");
    n.peg_requests.insert([2; 32], slot(r_id, Some(secret.clone()), false));
    assert_eq!(Node::request_lane_id(&n.peg_requests[&[2; 32]]), did, "the opened reclaim acts under its deposit's own id");
    assert!(n.reclaim_held_for(&did), "⛔ the depositor's own opened reclaim does not hold its deposit's mint back");
    assert!(!n.reclaim_held_for(&[0x33; 32]), "it holds no other deposit back");
    n.peg_requests.insert([2; 32], slot(r_id, Some(secret.clone()), true));
    assert!(!n.reclaim_held_for(&did), "a settled reclaim holds nothing back");
    n.peg_requests.insert([3; 32], slot(reclaim_request_id(&did, &[0x5b; 32]), Some(secret.clone()), false));
    assert!(!n.reclaim_held_for(&did), "⛔ a reclaim id not made with the depositor's secret holds the mint back");
}

#[cfg(test)]
mod receipt_history {
    use super::Node;
    use crate::{block, dag, hash::Hash32};
    use block::BlockId;
    use dag::Dag;
    // Synthetic headers test the history projection and real DAG indexing only. No blocks are mined.
    fn chain(n: u64, extra: usize) -> (Dag, Vec<BlockId>) {
        let mut dag = Dag::new();
        let mut ids = vec![];
        for i in 0..=n {
            let mut h = block::genesis_header();
            h.nonce = i;
            h.parents = ids.last().copied().into_iter().collect();
            let id = h.id();
            let count = if i == n - 90 { extra.max(1) } else { 1 };
            let txs = vec![Hash32::hash(&i.to_le_bytes()); count];
            assert!(dag.add_ancestor_anchor(h, txs, i as u128 + 1, i, ids.last().copied()));
            ids.push(id);
        }
        (dag, ids)
    }
    fn project(s: &Dag, ids: &[BlockId]) -> (Dag, usize, usize) {
        let anchor = *ids.last().unwrap();
        let held = s.get(&anchor).unwrap();
        let mut recovered = Dag::new();
        assert!(recovered.add_ancestor_anchor(held.header.clone(), held.tx_ids.clone(), held.blue_work, held.blue_score, None));
        let mut shells = Vec::new();
        Node::carry_folded_ancestors(s, Some(anchor), &Default::default(), &mut shells);
        let size = postcard::experimental::serialized_size(&shells).unwrap();
        for (b, w, score) in &shells {
            let src = s.get(&b.id()).unwrap();
            assert_eq!((&b.tx_ids, *w, *score), (&src.tx_ids, src.blue_work, src.blue_score));
            assert!(recovered.add_ancestor_anchor(b.header.clone(), b.tx_ids.clone(), *w, *score, None));
        }
        (recovered, size, shells.len())
    }
    #[test]
    fn opening_and_payment_survive_the_same_projection() {
        let (s, ids) = chain(225, 0);
        let (r, size, n) = project(&s, &ids);
        let named = |i: usize| {
            r.block_for_record_key(Dag::record_key(&ids[i])) == Some(ids[i])
                && r.get(&ids[i]).unwrap().tx_ids.contains(&Hash32::hash(&(i as u64).to_le_bytes()))
        };
        println!(
            "ghostdag_k={} ancestor_count={n} bytes={size} funding={} paid={}",
            s.params().ghostdag_k,
            named(94),
            named(183)
        );
        assert!(named(183));
        assert!(named(94), "opening transaction absent on observer");
        assert_eq!(r.which_in_past_of(&ids[225], &[ids[94], ids[183]]).len(), 2);
        assert!(!r.get(&ids[94]).unwrap().tx_ids.contains(&Hash32::hash(&93u64.to_le_bytes())));
    }
    #[test]
    fn bounded_and_keeps_mandatory_shells() {
        for extra in [1, 20000] {
            let (s, ids) = chain(1024, extra);
            let (r, size, n) = project(&s, &ids);
            let reach = dag::MERGEABLE_DEPTH + s.params().ghostdag_k + 1;
            for i in (1024 - reach)..1024 {
                assert!(r.get(&ids[i as usize]).is_some());
            }
            println!("pressure={extra} ancestor_count={n} bytes={size}");
            assert!(n <= Dag::DAG_PRUNE_KEEP_MARGIN as usize && size <= 512 * 1024);
            assert!(r.get(&ids[0]).is_none());
            if extra > 1 {
                assert!(r.get(&ids[934]).is_none());
            }
        }
    }

    #[test]
    fn the_required_window_survives_a_large_mandatory_shell() {
        let (dag, ids) = chain(90, 1);
        let mut shells = vec![(
            Node::header_shell(dag.get(&ids[89]).unwrap().header.clone(), vec![Hash32::ZERO; 20_000]),
            90,
            89,
        )];
        Node::carry_folded_ancestors(&dag, Some(ids[90]), &Default::default(), &mut shells);
        assert_eq!(shells.len(), (dag::MERGEABLE_DEPTH + dag.params().ghostdag_k + 1) as usize);
        assert_eq!(shells[0].0.tx_ids.len(), 20_000);
        assert!(shells.iter().any(|(b, _, _)| b.id() == ids[9]));
    }
}
