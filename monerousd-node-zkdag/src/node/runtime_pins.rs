// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! The pins of `node` that need a RUNTIME (moved whole from node/pins.rs): the runtime lives in the crate above the core, so
//! these do too (docs/NODE-CRATE-SPLIT-DEEP-AUDIT-20261129.md).
#![allow(unused_imports)]
use super::*;
use usdm_node_core::node::pins::*;
use usdm_node_core::node::tests::*;
use crate::spend_lock::{lock_msg, SpendLock};
use crate::hash::Hash32;

/// ⭐ PAYMENT LOCKS — A LOCK THAT OUTRUNS ITS PAYMENT COUNTS ON THE PAYEE'S NODE, OVER THE WIRE, UNDER THE TICK A REAL
/// NODE RUNS. MEASURED 2026-11-10 06:21 (two real nodes, the third run of three to read 50 %): the payee's node kept the
/// payer's validator's lock early and never counted it, because the lock book's housekeeping was called from
/// `NodeRuntime::tick` and a real node's driver runs `NodeRuntime::tick_relay`. Every pin before this one called the
/// door and the housekeeping directly, so none could see it.
/// Here two RUNTIMES are joined by a real cell link and ONLY `tick_relay` ever runs on either. A (the payer's node)
/// holds the payment; its validator's lock is submitted on A and crosses the link as `WireMsg::SpendLock`; B (the
/// payee's node) does not hold the payment yet, so its door keeps the lock early and counts nothing. Then the payment
/// reaches B's pool, and B's next ticks must count the lock: half the stake of two equal validators.
/// TWO-PARTY-REVIEWED: A signs and sends; B's book, read after B's own ticks, is what is asserted.
#[test]
fn speed_a_lock_that_outruns_its_payment_counts_on_the_payees_node_under_the_tick_a_real_node_runs() {
    use crate::spend_lock::{lock_msg, SpendLock};
    let (mut a, mut b) = (testnet_party_with_fold_depth(0), testnet_party_with_fold_depth(0));
    for n in [&mut a, &mut b] {
        n.reward_recipient = None;
        n.arm_template_double_for_test();
        n.set_finality_verifier(Box::new(crate::pqauth::MlDsaVerifier));
    }
    let keys: Vec<(Vec<u8>, Vec<u8>)> = (0..2).map(|_| crate::pqauth::ml_dsa_keypair()).collect();
    for n in [&mut a, &mut b] {
        for (pk, _) in &keys {
            n.admit_validator(crate::pqauth::pubkey_id(pk), 2000, 0).unwrap();
        }
    }
    let mut now = a.dag().get(&a.selected_tip().expect("tip")).expect("hdr").header.timestamp;
    for tag in 0..2u8 {
        now += a.params().target_spacing_ms;
        let blk = a.produce(now, Hash32::hash(&[b't', tag]), Hash32::hash(&[b'u', tag])).expect("A produces");
        assert!(matches!(b.ingest_block(blk, now + 100), crate::relay::RelayOutcome::Added(_)));
        let _ = b.fold_canonical_records();
    }
    let spend = honest_spend_tx_for_test(&mut a, &mut [&mut b], 0x10C7);
    let (statement, _tags) = Node::lock_statement_of(&spend).expect("calibration: a note spend has a statement");
    a.ingest_tx_unverified(spend.clone()).expect("A pools the spend");
    let expiry = a.lock_expiry_of(&spend).expect("calibration: A's ring holds the spend's anchor");
    assert_eq!(b.lock_expiry_of(&spend), Some(expiry), "calibration: both nodes read one lifetime for the payment");
    let genesis = a.params().genesis_parity_commit.clone();
    let lock = SpendLock {
        pubkey: keys[0].0.clone(),
        statement,
        expiry,
        sig: crate::pqauth::ml_dsa_sign(&lock_msg(&genesis, &statement, expiry), &keys[0].1).expect("signs"),
        round: None,
    };

    let (link_a, link_b) = crate::transport::LoopbackTransport::pair();
    let mut ra = crate::node_runtime::NodeRuntime::new(a, link_a);
    let mut rb = crate::node_runtime::NodeRuntime::new(b, link_b);
    assert!(ra.submit_spend_lock(lock), "calibration: A's door counts its validator's lock and gossips it");
    assert_eq!(ra.node().lock_weight_bp(&statement), 5000, "calibration: one of two equal validators on the payer's node");

    // the lock crosses the link; ONLY the real node's tick runs, on both sides
    let early = locks::DoorTally::Early as usize;
    let step = crate::net::COVER_INTERVAL_MS.max(1);
    now += 10_000;
    for _ in 0..600 {
        if rb.node().lock_door_tally()[early] > 0 {
            break;
        }
        now += step;
        let _ = ra.tick_relay(now);
        let _ = rb.tick_relay(now);
    }
    assert_eq!(rb.node().lock_door_tally()[early], 1, "calibration: A's lock crossed the link and B's door kept it early");
    assert_eq!(rb.node().lock_weight_bp(&statement), 0, "⛔ a lock was counted for a payment this node does not hold");

    // the payment reaches the payee's node; its own ticks must now count the waiting lock
    rb.node_mut().ingest_tx_unverified(spend.clone()).expect("the payment reaches B's pool");
    for _ in 0..4 {
        now += step;
        let _ = rb.tick_relay(now);
    }
    assert_eq!(
        rb.node().lock_weight_bp(&statement),
        5000,
        "⛔ the lock that outran its payment was never counted on a node running the real driver's tick (the payee would read one validator's stake forever)"
    );
    assert_eq!(rb.node().lock_door_tally()[locks::DoorTally::CountedFromEarly as usize], 1);
}
