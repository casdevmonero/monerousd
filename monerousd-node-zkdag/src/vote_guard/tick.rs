// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! `vote_guard::vote_tick` — the one function of `vote_guard` that drives the RUNTIME, so it lives in the crate that holds the runtime
//! (docs/NODE-CRATE-SPLIT-DEEP-AUDIT-20261129.md). Moved whole from `vote_guard.rs`; `crate::vote_guard::vote_tick` still names it.
#![allow(unused_imports)]
use super::*;

/// ONE voter tick, shared by the daemon, the in-process node and the simulator: the levels this key may sign
/// ([`targets_above`] under the runtime lock), each height RESERVED write-ahead and signed OUTSIDE the lock, then each
/// cert submitted (counted locally + gossiped) under the lock. A refused reservation stops the tick (nothing at or above
/// it is signed); a level whose signature fails is skipped, as both voters did. Returns each cast level and its outcome.
/// ROOT-LAYER: the vote is produced here for every voter — before, two loops produced it by two rules and the simulator
///   had none.
/// MEASURED: link 43, night/perf-flat-20261008-154831-high.log — P4 `finalized 0` at tip 3,171 and at 20,333, every node
///   `serving 0 certificate(s)` (nothing ever voted in the simulator).
/// MUST-STAY-GREEN: the vote_guard pins (db370), the finality pins in node.rs (`a_finality_vote_cannot_finalize…`), the fast
///   journey.
/// cons: none — the in-process voter's own steps, moved here; the daemon's voter now waits the measured 32-level depth.
pub fn vote_tick<T: crate::transport::CellTransport>(
    rt: &std::sync::Mutex<crate::node_runtime::NodeRuntime<T>>,
    guard: &mut VoteGuard,
    pk: &[u8],
    sk: &[u8],
) -> Vec<(u64, crate::validator::FinalityVoteOutcome)> {
    #[cfg(test)]
    let mut tip_trace = String::new();
    let targets = {
        let r = rt.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(test)]
        if let Some(t) = r.node().selected_tip() {
            let mut tips: Vec<String> = r.node().dag().tips().iter().map(|x| format!("{}:{}", &x.to_hex()[..6], r.node().dag().get(x).map_or(0, |n| n.blue_score))).collect();
            tips.sort();
            tip_trace = format!("tip {}:{} of {tips:?}", &t.to_hex()[..6], r.node().dag().get(&t).map_or(0, |n| n.blue_score));
        }
        // SPEED L2: the depth follows this voter's own measured relay round (`VoteGuard::settle_levels`), never past today's.
        // CHAIN-OBJECT: the finality vote this depth leads to (`Class::FinalityVote`, carried by a block and tallied at the
        // fold) is the only thing that moves finality. The depth decides WHEN this voter signs, exactly as the constant did
        // against this node's own tip; no node reads another node's depth, and no two nodes need to agree on it.
        let settle = match r.node().selected_tip().and_then(|t| r.node().dag().get(&t).map(|n| n.blue_score)) {
            Some(tip_blue) => {
                let now_ms = r.now_unix_ms();
                guard.note_tip(tip_blue, now_ms);
                // SPEED stage 2: the wait is one whole-block fetch plus one small round trip while nothing this node was
                // told about is still on its way; two whole-block fetches otherwise (`VoteGuard::settle_need_ms`).
                // CHAIN-OBJECT: the carried finality vote is the transition; this only times this voter's signature.
                // ⭐ V3 (spec LEVEL-AGGREGATE §15.2, speed5 2026-11-16) — WITH NO MEASURE, THE DERIVED TIME, NEVER A BLOCK COUNT.
                // A voter with fewer than RELAY_ROUND_MIN measured pulls by id (a fresh process; a producer whose peers'
                // blocks reach it by relay parts) had no measure and fell to FINALITY_SETTLE: 8 LEVELS, a block count whose
                // time is 8 × the level interval. MEASURED on real nodes (rig ~/.usdmd-net-af58, main 5b6d9720, 2 nodes,
                // 11:25): node 0 holds no relay-round record, node 1 two samples (< 4); every height was seen final 73-78 s
                // after its block's timestamp, all of it timestamp → first vote, quorum 0 ms after.
                // The wait is for a sibling to arrive, and that is a TIME: two relay rounds of one block, the one derived
                // constant the producer's spacing and the fold depth already use (`dag::FOLD_SETTLE_MS`, ≈ 9.3 s at the
                // reference rate). A measure, once it exists, replaces it, longer or shorter, as before.
                // Voter policy only: what makes a vote valid, one vote per level, the write-ahead record and slashing are
                // untouched; a level whose votes split is skipped and the next agreed level finalizes its past (liveness, as
                // with any short measure). AI RESISTANT: (b) a timer; the finality rule it feeds is a 2/3 bonded quorum.
                // SCALE: a constant. cons: 0 B; on a link slower than the reference a fresh voter may sign before a sibling
                // arrives while it has under RELAY_ROUND_MIN rounds measured, costing that level, never safety.
                let need = VoteGuard::settle_need_ms(
                    r.relay_round_max_ms(),
                    crate::node_runtime::small_round_max_ms(),
                    r.block_fetch_outstanding(now_ms),
                )
                .or(Some(crate::dag::FOLD_SETTLE_MS));
                guard.settle_levels_by_need(tip_blue, now_ms, need)
            }
            None => FINALITY_SETTLE,
        };
        targets_above_for(r.node(), guard, Some(crate::pqauth::pubkey_id(pk)), settle, FINALITY_CATCH_UP)
    };
    let mut cast = Vec::new();
    #[cfg(test)]
    if std::env::var("REPLAY_TX_TRACE").is_ok_and(|v| v == "all") {
        let t: Vec<(String, u64)> = targets.iter().map(|(b, h)| (b.to_hex()[..8].to_string(), *h)).collect();
        eprintln!("[tx-trace] voter t 0 vote-targets pk{:02x}{:02x} above {} {t:?} {tip_trace} 00000000 link None · []", pk[0], pk[1], guard.last_voted());
    }
    for (block, height) in targets {
        // The height reaches the disk BEFORE a signature at it exists; a refused reservation signs nothing.
        if !guard.reserve(height) {
            break;
        }
        let sig = match crate::pqauth::ml_dsa_sign(&crate::pqauth::finality_vote_msg(&block, height), sk) {
            Some(s) if !s.is_empty() => s,
            _ => continue,
        };
        let outcome = {
            let mut r = rt.lock().unwrap_or_else(|e| e.into_inner());
            r.submit_finality_vote(crate::validator::VoteCert { pubkey: pk.to_vec(), block, height, sig })
        };
        #[cfg(test)]
        crate::budget_clock::replay_tx_trace(&format!("vote-cast h{height} pk{:02x}{:02x} {outcome:?}", pk[0], pk[1]), &block.0, None);
        if crate::validator::finality_trace_enabled() {
            eprintln!("[finality-vote] cast h={height} block={} outcome={outcome:?}", &block.to_hex()[..8]);
        }
        cast.push((height, outcome));
    }
    // ⭐⭐ FIN-ROSTER-CARRIED piece 2b: beside its votes, the seat attests the next epoch's roster once its own fold derived it
    let due = {
        let r = rt.lock().unwrap_or_else(|e| e.into_inner());
        r.node().roster_attest_due(&crate::pqauth::pubkey_id(pk))
    };
    if let Some((epoch, digest)) = due {
        if let Some(sig) = crate::pqauth::ml_dsa_sign(&crate::roster_attest_tx::roster_attest_msg(epoch, &digest), sk) {
            let a = crate::roster_attest_tx::RosterAttest { pubkey: pk.to_vec(), epoch, digest, sig };
            let mut r = rt.lock().unwrap_or_else(|e| e.into_inner());
            let _ = r.node_mut().publish_roster_attest(&a);
        }
    }
    // ⭐ §BR-10: beside its votes, the validator signals every Started deployment its release implements (once per window)
    let due = {
        let r = rt.lock().unwrap_or_else(|e| e.into_inner());
        r.node().deployment_signal_due(&crate::pqauth::pubkey_id(pk))
    };
    for (bits, window) in due {
        let vid = crate::pqauth::pubkey_id(pk);
        if let Some(sig) = crate::pqauth::ml_dsa_sign(&crate::deployment_signal_tx::signal_msg(&vid, bits, window), sk) {
            let t = crate::deployment_signal_tx::DeploymentSignalTx { vid, bits, window, pubkey: pk.to_vec(), sig };
            let mut r = rt.lock().unwrap_or_else(|e| e.into_inner());
            let _ = r.node_mut().publish_deployment_signal(&t);
        }
    }
    // ⭐ §BR-9a: a custodian deals for the epoch now dealing, once — fresh seed and Shamir coefficients from OS entropy,
    // shares sealed to the roster's custody keys; the key sum and every member's share capture are the fold's.
    let (deal_due, now_ms) = match rt.lock() {
        Ok(r) => (r.node().epoch_key_deal_due(&crate::pqauth::pubkey_id(pk)), r.now_unix_ms()),
        Err(poisoned) => {
            let r = poisoned.into_inner();
            (r.node().epoch_key_deal_due(&crate::pqauth::pubkey_id(pk)), r.now_unix_ms())
        }
    };
    let due_epochs: std::collections::BTreeSet<u64> = deal_due.iter().map(|(e, _)| *e).collect();
    guard.deal_tried_ms.retain(|e, _| due_epochs.contains(e));
    for (epoch, roster) in deal_due {
        // a deal the pool did not take is tried again after the peg lane's publish backoff, never every 200 ms tick
        if guard.deal_tried_ms.get(&epoch).is_some_and(|t| now_ms.saturating_sub(*t) < crate::peg_attest::PEG_PUBLISH_BACKOFF_MS) {
            continue;
        }
        guard.deal_tried_ms.insert(epoch, now_ms.max(1));
        let t = crate::shamir::two_thirds_threshold(roster.len());
        let seed = crate::cashout_ticket::fresh_entropy(32).and_then(|s| <[u8; 32]>::try_from(s.as_slice()).ok());
        let coeffs = crate::cashout_ticket::fresh_entropy(t.saturating_sub(1) * 32);
        if let (Some(seed), Some(coeffs)) = (seed, coeffs) {
            if let Some(deal) = crate::epoch_deal_tx::build(pk, sk, epoch, &roster, &seed, &coeffs) {
                // A-F227: the seed is kept BEFORE its deal is pooled, so this custodian can re-deal the round to custody
                // bonded later (a crash between the two never loses it)
                let mut r = rt.lock().unwrap_or_else(|e| e.into_inner());
                r.node_mut().keep_dealt_seed(epoch, seed);
                let _ = r.node_mut().publish_epoch_key_deal(&deal);
            }
        }
    }
    // ⭐⭐ A-F227: each round this custodian dealt is RE-DEALT to the custody bonded since, from the same seed (so the epoch key,
    // and every ticket sealed to it, is unchanged) with fresh Shamir coefficients from OS entropy. Then a round dealt a day
    // ahead over a smaller set (on a one-bond launch, the founding seat alone) opens without a seat that has since gone dark.
    let vid = crate::pqauth::pubkey_id(pk);
    let redeal_due = rt.lock().unwrap_or_else(|e| e.into_inner()).node().epoch_key_redeal_due(&vid);
    let redeal_epochs: std::collections::BTreeSet<u64> = redeal_due.iter().map(|(e, _)| *e).collect();
    guard.redeal_tried_ms.retain(|e, _| redeal_epochs.contains(e));
    for (epoch, roster) in redeal_due {
        if guard.redeal_tried_ms.get(&epoch).is_some_and(|t| now_ms.saturating_sub(*t) < crate::peg_attest::PEG_PUBLISH_BACKOFF_MS) {
            continue;
        }
        guard.redeal_tried_ms.insert(epoch, now_ms.max(1));
        let Some(seed) = rt.lock().unwrap_or_else(|e| e.into_inner()).node().epoch_key_redeal_seed(&vid, epoch) else {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a public epoch number of a public custody round.
            eprintln!("[epoch-key] ⛔ a re-deal is owed for epoch {epoch}, a round this custodian dealt, but no seed of it is held here — its tickets rest on its old roster");
            continue;
        };
        let t = crate::shamir::two_thirds_threshold(roster.len());
        let Some(coeffs) = crate::cashout_ticket::fresh_entropy(t.saturating_sub(1) * 32) else { continue };
        if let Some(redeal) = crate::epoch_deal_tx::build(pk, sk, epoch, &roster, &seed, &coeffs) {
            let _ = rt.lock().unwrap_or_else(|e| e.into_inner()).node_mut().publish_epoch_key_redeal(&redeal);
        }
    }
    cast
}
