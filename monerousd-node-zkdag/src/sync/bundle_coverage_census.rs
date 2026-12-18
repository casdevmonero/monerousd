// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! The bundle-coverage census of `sync` (moved whole from sync.rs's tests): it reads the harness's authority manifests, and
//! the harness lives in the crate above the core, so this test does too (docs/NODE-CRATE-SPLIT-DEEP-AUDIT-20261129.md).
#![allow(unused_imports)]
use super::*;

/// ⭐⭐⭐ THE BUNDLE-COVERAGE CENSUS — EVERY CHAIN-DERIVED FIELD A JUMPER NEEDS RIDES THE CERTIFIED BUNDLE.
///
/// A node that joins by DSYNC holds ONLY what the certified bundle carries. The authority manifests declare which
/// node and peg fields are `ChainDerived` (a node fed blocks must reach the same value), but that claim is
/// tested for BLOCK-fed peers, never for BUNDLE-fed ones. The same miss was found three times, each by reading the
/// adopt path after the divergence was already possible: §DD (the peg ledger, 9/17), DB-251 (price marks), and
/// DB-259 (bond locks: a jumper released an immature unbond the origin refused, measured weight 0 vs 50,000).
///
/// Every `ChainDerived` entry must be CARRIED (the bundle fields named below exist in `NullifierSnapshot` or
/// `SyncBundle`) or REDERIVED (a named mechanism rebuilds it on a jumper, with the reason). Anything else is listed
/// as uncovered, and this test is RED until it is closed. The uncovered list is the measurement.
#[test]
fn every_chain_derived_field_rides_the_certified_bundle_or_is_rebuilt_by_a_named_mechanism() {
    use crate::harness::fuzz::authority::{Authority, AUTHORITY_MANIFEST};
    use crate::harness::fuzz::authority_peg::PEG_AUTHORITY_MANIFEST;
    let src = include_str!("../sync.rs");
    let fields_of = |decl: &str| -> std::collections::BTreeSet<String> {
        let start = src.find(decl).unwrap_or_else(|| panic!("the census must find `{decl}`"));
        let body = &src[start..];
        let end = body.find("\n}").expect("the struct closes");
        body[..end]
            .lines()
            .filter_map(|l| l.trim().strip_prefix("pub "))
            .filter_map(|l| l.split(':').next())
            .map(|n| n.trim().to_string())
            // Digits are legal in a Rust field name: `l2_state_root` read as "not a bundle field" while it was
            // declared, carried and bound (DB-357) — a census that cannot read a field reports a false gap.
            .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
            .collect()
    };
    let mut bundle = fields_of("pub struct NullifierSnapshot {");
    bundle.extend(fields_of("pub struct SyncBundle {"));
    assert!(bundle.len() > 20, "CALIBRATION: the census reads the bundle's fields ({})", bundle.len());
    const CARRIED: &[(&str, &[&str])] = &[
        ("validators", &["bonded_validators", "finality_validators", "custody_seat_active_from", "finality_seat_active_from", "departed_custody_seats", "departed_finality_seats", "finality_voted_epochs", "slashed_validators", "slashed_bond_burned", "validator_bond_commit", "validator_custody", "validator_kem_eks", "custody_seat_numbers", "validator_vote_keys"]),
        ("bond_locked", &["bond_locked_notes"]),
        ("unbonding", &["unbonding"]),
        ("bond_height", &["bond_heights"]),
        ("letter_acc", &["letter_acc"]),
        ("sparse_acc", &["sparse_root"]),
        ("nf_unspent_acc", &["nf_unspent_acc"]),
        ("nf_cover_conf_acc", &["nf_cover_conf_acc"]),
        ("dsol_tokens", &["dsol_registry_peaks", "dsol_registry_count"]),
        ("served_membership_acc", &["membership_tip"]),
        ("membership_tip_prev", &["membership_tip"]),
        ("membership_tip_root", &["membership_tip"]),
        ("spend_frontier", &["frontier"]),
        ("nf_fold_seq", &["fold_carry"]),
        ("nf_fold_base", &["nf_fold_base_words", "nf_fold_span"]),
        ("nf_base_prev", &["nf_fold_base_words"]),
        ("certified_anchor_score", &["anchor_blue_score"]),
        // peg sub-fields
        ("reserve_commit", &["peg_reserve_commit"]),
        ("minted_commit", &["peg_minted_commit"]),
        ("reserve_hwm_commit", &["peg_reserve_hwm_commit"]),
        ("ratio_bps", &["peg_ratio_bps"]),
        ("redeem_floor_bps", &["peg_redeem_floor_bps"]),
        ("yield_rate_bps", &["peg_yield_rate_bps"]),
        ("price_marks", &["peg_price_marks"]),
        // DB-357 part 1: carried + bound in sync_binding.
        ("wrapped_assets", &["peg_wrapped_assets"]), // DB-271 carried it; the census map was stale
        ("pools", &["peg_pools"]), // LIQUIDATION §10: carried + bound in sync_binding
        // LIQUIDATION §10: `PegLedger::pool_census` carries every closed epoch's words INSIDE `peg_pools` (an asset's
        // highest epoch is its pool, every lower one a close) and `adopt_certified_pools` splits them back.
        ("pool_closes", &["peg_pools"]),
        // A-F50: the IonSwap pool book — pending orders, USDm held, pool count — carried + bound in sync_binding.
        ("ion_pending", &["peg_ion_pending"]),
        ("ion_usdm_held", &["peg_ion_usdm_held"]),
        ("ion_pools", &["peg_ion_pools"]),
        // DB-274 (dir_set): the certified `dir_acc` is bound; the entries behind it are rebuilt by the refill door
        // (`dir_refill_page`), which applies the certified sequence in its one order and refuses any other.
        ("directory", &["dir_acc"]),
        ("retention_endowment_commit", &["peg_retention_endowment_commit"]),
        ("l2_state_root", &["l2_state_root"]),
        ("root_history", &["root_history_peaks_hex"]),
        // SATOSHI: carried + bound in sync_binding (the issued total and the pendulum snapshot).
        ("sat_issued", &["peg_sat_issued"]),
        ("pendulum_epoch_next", &["peg_pendulum"]),
        ("pendulum_share_bps", &["peg_pendulum"]),
        ("contract_state_root", &["peg_br"]), // §BR-12 L1: carried + bound (`PegBrWords`)
        ("fee_pool_stakers", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("fee_pool_bonders", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("fee_pool_surplus", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("fee_pool_miner", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("miner_quarter_next", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("miner_rate", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("miner_accrual", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("miner_quarter_start", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("bond_yield_lo", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("bond_yield_hi", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("bonder_accrual", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("set_aside_applied", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("deployments", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("release_attestations", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("stake_paid_commit", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("stakers_snap_epoch_next", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("stakers_snap_pool", &["peg_br"]), // §BR: carried + bound (`PegBrWords`)
        ("epoch_keys", &["peg_br"]), // §BR-9a: carried + bound (`PegBrWords`)
        ("epoch_anchors", &["peg_br"]), // §19.4: carried + bound (`PegBrWords`)
        ("price_history", &["peg_br"]), // §BR-4: carried + bound (`PegBrWords`)
        ("repayment_sat_pot", &["peg_br"]), // §BR-3 17.5 / §BR-8: carried + bound (`PegBrWords`)
        ("theft_loss_open_sats", &["peg_br"]), // §BR-3 17.5 / §BR-8: carried + bound (`PegBrWords`)
        ("repayment_owed_atomic", &["peg_br"]), // §BR-3 17.5 / §BR-8: carried + bound (`PegBrWords`)
        ("haircut_remainder_atomic", &["peg_br"]), // §BR-3 17.5 / §BR-8: carried + bound (`PegBrWords`)
        ("haircut_events", &["peg_br"]), // §BR-3 17.5 / §BR-8: carried + bound (`PegBrWords`)
        ("decoy_epoch_next", &["peg_br"]), // §BR-3 17.5 / §BR-8: carried + bound (`PegBrWords`)
        ("decoy_credit", &["peg_br"]), // §BR-3 17.5 / §BR-8: carried + bound (`PegBrWords`)
        ("decoy_budget", &["peg_br"]), // §BR-3 17.5 / §BR-8: carried + bound (`PegBrWords`)
        ("decoy_spent", &["peg_br"]), // §BR-3 17.5 / §BR-8: carried + bound (`PegBrWords`)
        ("vault_keys", &["peg_br"]), // SAFE AT SCALE §3f R1: the custody key record, carried + bound (`PegBrWords::vault_keys`)
        ("vault_parts", &["peg_br"]), // SAFE AT SCALE §3g.1: the parts at rest, carried + bound (`PegBrWords::vault_parts`)
        ("custody_cost_debt", &["peg_br"]), // SAFE AT SCALE §3f R6: carried + bound (`PegBrWords`)
        ("custody_cost_retired", &["peg_br"]), // SAFE AT SCALE §3f R6: carried + bound (`PegBrWords`)
        ("open_decoys", &["peg_br"]), // §BR-3 17.5 / §BR-8: carried + bound (`PegBrWords`)
        ("unit_book", &["peg_br"]), // §BR-4/§BR-7: carried + bound (`PegBrWords`)
        ("defi_book", &["peg_br"]), // §BR-15: carried + bound (`PegBrWords`)
    ];
    const REDERIVED: &[(&str, &str)] = &[
        ("relay", "the DAG is rebuilt from the bundle's anchor_block, tip_block and tips"),
        ("account_acc", "read from the certified tip header"),
        ("account_buckets", "the account DA lane delivers bucket rows, admitted against the certified accumulator"),
        ("da_mem", "the DA lane: each fetched record is admitted against the certified accumulator"),
        ("da_ladder_mem", "the DA lane (sealed ladder blobs are served, not carried)"),
        ("da_tags_mem", "the DA lane"), ("da_targets_mem", "the DA lane"), ("da_ord_mem", "the DA lane"),
        ("da_leafstart_mem", "the DA lane"), ("da_ord_rev_mem", "the DA lane"), ("da_ord_top", "the DA lane"),
        ("da_macc_rev_mem", "the DA lane"), ("da_macc_fwd_mem", "the DA lane"), ("da_macc_first", "the DA lane"),
        ("da_top", "the DA lane"), ("da_base", "the DA lane"), ("served_seq", "the DA lane"),
        ("nf_blocks", "the nullifier warm stream rebuilds the tree store behind the certified sparse root"),
        ("nf_leaves", "the nullifier warm stream"),
        // DB-357 part 1 — rebuilt, each with its reason (docs/DB-357-*.md §2):
        ("order_book", "a RAM-only matching index, refilled by gossip reflood (`reflood_page`); not an authority — a \
            fill is authorized by the pool and by the maker note's nullifier in the CARRIED spent set, so a stale \
            order books but can never fill"),
        ("finality", "re-formed from the CARRIED finality votes (`Class::FinalityVote` in `Block::bond_set`, tallied at \
            each body's graft over the CARRIED validator set — G2 2026-10-22); `None` is the designed 'no bound' \
            state, and an uncertified carried floor would be a permanent-capture lever"),
        // DB-274 P4b B1 — a one-time id (a burned USDm note, a deposit's key, a liquidation key) RETIRES AS A
        // NULLIFIER in the certified spent set the bundle carries (`sparse_root` + the band); the ledger's sets are
        // the class doors' early refusal over what THIS node applied, and a re-carried object is refused at the fold
        // by the set rule (`respend_decide_at_fold`, measured by the db367 / db358 r3 pins). A jumper's empty set
        // therefore admits nothing the chain refused: the fold decides before the door's answer matters.
        ("spent_burns", "a burned note's nullifier is in the CARRIED spent set (P4b B1); the set is a local cache"),
        ("confidential_deposit_ids", "a deposit's one-time id retires as a nullifier in the CARRIED spent set (P4b B1)"),
        ("liquidated", "a liquidation key retires as a nullifier in the CARRIED spent set (P4b B1)"),
    ];
    let mut uncovered: Vec<String> = Vec::new();
    let mut judge = |name: &str, what: &str| {
        if let Some((_, fs)) = CARRIED.iter().find(|(n, _)| *n == name) {
            let missing: Vec<&str> = fs.iter().copied().filter(|f| !bundle.contains(*f)).collect();
            if !missing.is_empty() {
                uncovered.push(format!("{what}{name} (named carrier(s) {missing:?} are not bundle fields)"));
            }
        } else if !REDERIVED.iter().any(|(n, _)| *n == name) {
            uncovered.push(format!("{what}{name}"));
        }
    };
    for (name, a) in AUTHORITY_MANIFEST {
        if matches!(a, Authority::ChainDerived) && *name != "peg" {
            judge(name, "");
        }
    }
    for (name, a) in PEG_AUTHORITY_MANIFEST {
        if matches!(a, Authority::ChainDerived) {
            judge(name, "peg.");
        }
    }
    assert!(
        uncovered.is_empty(),
        "⛔⛔⛔ {} CHAIN-DERIVED FIELD(S) A NODE THAT JOINS BY DSYNC DOES NOT INHERIT — each is a value a jumper \
         holds differently from every node that watched the chain (the DB-259 shape: measured weight 0 vs 50,000):\n  {}",
        uncovered.len(),
        uncovered.join("\n  ")
    );
}
