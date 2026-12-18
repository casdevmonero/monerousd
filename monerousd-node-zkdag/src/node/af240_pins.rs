// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐ A-F240 (lane eco, 2026-12-06; net/findings.tsv A-F240; docs/DEFI-LEG-PATH-DEEP-AUDIT-20261206.md) — A DeFi SLOT'S MEMBER LEG ON
//! BOTH SIDES OF THE CONSTANT-CHAIN SWITCH. MEASURED on lap 7 5a's rig (cov6): `/defi_claim_member_leg` answered "the path is
//! incomplete (a window it needs is missing)" for every note on all three nodes, so no DeFi order ever left "preparing". CAUSE (read,
//! then shown by the first run of these pins on ee0a32d3d): under the switch the fold builds NO member spine (`fold.rs`, the record
//! step's canon arm: "built for NO record alike"), so the node's member book has no frontier to prove against, while a slot under
//! the switch carries NO leg at all (`chain_object.rs` `Class::DefiSlots` refuses one; `defi_lane.rs` `slot_dead` drops one): its
//! absence wrapper is its membership. The wallet asked for a leg nothing could build and nothing would accept.
use super::tests::*;
use super::*;

/// A party that folded the spendable note `k` until the test helper's book holds its path (before the switch: the member spine is
/// built), then `extra` more blocks. Returns the party, the note's commitment and the next block time.
fn folded_note(k: u64, extra: u64) -> (Node, [u8; 32], u64) {
    let mut a = testnet_party_folding_at_tip();
    let (note, cm) = Node::test_spendable_note(k);
    let _ = a.carry_notes_in_a_block_for_test(5_000, &note);
    let mut ts = 6_000u64;
    for i in 0..4u64 {
        if a.member_path_ready_for_test(&cm) {
            break;
        }
        let _ = a.produce(ts, Hash32::hash(&i.to_le_bytes()), Hash32::hash(b"af240")).expect("A produces");
        ts += 600;
    }
    assert!(a.member_path_ready_for_test(&cm), "PRECONDITION: the note folded and the helper's book holds its path");
    for j in 0..extra {
        let _ = a.produce(ts, Hash32::hash(&(100 + j).to_le_bytes()), Hash32::hash(b"af240-extra")).expect("A produces");
        ts += 600;
    }
    (a, cm, ts)
}

/// ⭐ A-F240 — UNDER THE CONSTANT CHAIN THE NODE ANSWERS A DeFi SLOT'S LEG ASK WITH NO LEG, at once, and with the leaf commitment the
/// slot binds (`note_leaf_commitment(note_leaf_of(cm), binder, blind)`, the value the retired leg's tuple carried), so a wallet already
/// installed that still asks (`/defi_claim_member_leg`, `/claim_member_leg`) builds the bare slot the door accepts. Both of the node's
/// leg functions answer alike (the epoch-anchor one and the newest-root one). RED before A-F240: "no epoch anchor has folded here
/// since start yet" / "the path is incomplete" for every note, for ever.
#[test]
fn af240_under_the_constant_chain_a_defi_slots_leg_ask_is_answered_bare_with_its_leaf_commit() {
    crate::params::set_canon_live_for_test(Some(true));
    let mut a = testnet_party_folding_at_tip();
    let (note, cm) = Node::test_spendable_note(137);
    let _ = a.carry_notes_in_a_block_for_test(5_000, &note);
    let mut ts = 6_000u64;
    for i in 0..3u64 {
        let _ = a.produce(ts, Hash32::hash(&i.to_le_bytes()), Hash32::hash(b"af240-canon")).expect("A produces");
        ts += 600;
    }
    let binder = crate::spend_frontier::cm_bytes_to_root(&[1u8; 32]).expect("a canonical binder");
    let blind = usdm_decider::poseidon2_compress::lanes_of(&[3, 0xF240]);
    let want = usdm_decider::note_membership_air::note_leaf_commitment(crate::spend_frontier::note_leaf_of(&cm), binder, blind);
    let at_anchor = a.member_leg_at_epoch_anchor(&cm, binder, blind);
    let at_newest = a.member_leg_for_note(&cm, binder, blind);
    crate::params::set_canon_live_for_test(None);
    let (carrier, tuple, lc, _) = at_anchor.unwrap_or_else(|why| panic!("⛔ A-F240: the DeFi leg ask is refused under the switch: {why}"));
    assert!(carrier.is_empty() && tuple.is_empty(), "⛔ A-F240: a slot under the switch must carry no member leg (the DefiSlots door refuses one)");
    assert_eq!(lc, want, "⛔ A-F240: the bare answer's leaf commitment is not the slot's own (a claim's binding check would refuse it)");
    let (c2, t2, lc2) = at_newest.unwrap_or_else(|why| panic!("⛔ A-F240: the newest-root leg ask is refused under the switch: {why}"));
    assert!(c2.is_empty() && t2.is_empty() && lc2 == want, "⛔ A-F240: the two leg asks disagree under the switch");
}

/// ⭐ A-F240 KEEPS — BEFORE THE SWITCH the routes' member book still holds a folded note's path, as the test helper's does, right after
/// the note is ready and 12 blocks later (more of its windows completed): the bare answer is the switch's arm only.
#[test]
fn af240_before_the_switch_the_routes_member_book_holds_a_folded_notes_path() {
    crate::params::set_canon_live_for_test(Some(false));
    let mut verdicts = Vec::new();
    for extra in [0u64, 12] {
        let (a, cm, _) = folded_note(131, extra);
        let book = a.member_book_for_note(&cm).expect("the routes' book builds");
        verdicts.push((extra, book.path_ready(&cm), book.explain_unready(&cm)));
    }
    crate::params::set_canon_live_for_test(None);
    for (extra, ready, why) in verdicts {
        assert!(ready, "⛔ ({extra} blocks past ready): the routes' book holds no path before the switch: {why}");
    }
}
