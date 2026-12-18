// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! ⭐ A-F318 — ONE ASK PER RECORD IN FLIGHT: the one decider of "is this record already on its way to this node?".
//!
//! A node that owes record bytes asks a peer for them by ordinal (the by-range ask, kind 0). The ask was built from the whole
//! want set on EVERY tick, so a record still crossing the link was asked, served and sent again on each tick until it landed
//! and was applied. MEASURED (netsim Earn flow, 0d66034aa, two nodes on the modelled Tor link): 942 MB of kind-0 answers in
//! ~35 simulated minutes, the largest inbound flow of the run, ahead of every block body; the follower fell behind, jumped to
//! a certified bundle and its DeFi batches went back a step (S-NODE-AGREE).
//!
//! THE RULE (BORROWED: Bitcoin Core's `MarkBlockAsInFlight` / `BLOCK_DOWNLOAD_TIMEOUT`: an item is asked once and asked again
//! only when its ask has expired): [`AskLedger::due`] returns the wanted ordinals NOT asked within `rearm_ms`, and records each
//! one it returns as asked now. A record that lands leaves the want set, so it is never due again; one whose answer was lost
//! or refused is due again after `rearm_ms`, so a want is never abandoned (MONEY NEVER EXPIRES: a record owed is asked until
//! it arrives, at one ask per interval instead of one per tick).
//!
//! STATE AFTER A YEAR OF REORGS, RESTARTS AND JOINS: at most [`ASK_RING`] (ordinal, sent-at) pairs, the oldest dropped first
//! (a dropped entry is simply due again); process-local, rebuilt empty on restart (the first tick asks everything owed, as a
//! fresh node does). Nothing here is consensus: it decides only when an ask leaves, never what is believed (a served record
//! is admitted by `accept_fetched_record` against a root the node holds).
//! SCALE: O(ASK_RING) a tick, independent of height, nodes and records; the ask's width stays the caller's
//! (`TX_REQ_FIXED_COUNT`). AI RESISTANT: (b) code — a peer that withholds an answer costs one interval, never a flood.
//! O1-FOOTPRINT-REVIEWED: a fixed ring of ASK_RING pairs.

use std::collections::VecDeque;

/// The most asks the ledger remembers: eight full-width asks (`TX_REQ_FIXED_COUNT` = 32 ordinals each).
pub const ASK_RING: usize = 256;

/// Requests in flight, keyed by ordinal or by full public block id. Using the
/// full key prevents aliasing two different blocks into the same retry timer.
#[derive(Debug, Default, Clone)]
pub struct AskLedger<Key = u64> {
    asked: VecDeque<(Key, u64)>,
}

impl<Key: Eq + Copy> AskLedger<Key> {
    /// The wanted ordinals to ask now, in the caller's order: each one not asked within `rearm_ms` of `now_ms`. Every
    /// ordinal returned is recorded as asked at `now_ms`; an ask older than `rearm_ms` is forgotten first.
    pub fn due(&mut self, wanted: &[Key], now_ms: u64, rearm_ms: u64) -> Vec<Key> {
        self.asked.retain(|(_, at)| now_ms.saturating_sub(*at) < rearm_ms);
        let mut out = Vec::with_capacity(wanted.len());
        for &o in wanted {
            if out.contains(&o) || self.asked.iter().any(|(a, _)| *a == o) {
                continue;
            }
            out.push(o);
        }
        for &o in &out {
            if self.asked.len() >= ASK_RING {
                self.asked.pop_front();
            }
            self.asked.push_back((o, now_ms));
        }
        out
    }

    /// Forget every ask (an adopt replaced the state the asks were made against: everything owed is due again).
    pub fn clear(&mut self) {
        self.asked.clear();
    }

    /// How many asks are remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.asked.len()
    }

    /// Whether no ask is remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.asked.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wanted record is asked once and not again while its ask is in flight; once the interval passes it is due again,
    /// so a want is never abandoned. TAMPER: with no ledger (every wanted ordinal every tick) the second tick re-asks.
    #[test]
    fn a_record_in_flight_is_not_asked_again_until_its_ask_expires() {
        let mut l = AskLedger::default();
        assert_eq!(l.due(&[5, 6, 7], 1_000, 45_000), vec![5, 6, 7], "every owed record is asked on the first tick");
        assert!(l.due(&[5, 6, 7], 1_500, 45_000).is_empty(), "⛔ A-F318: a record in flight was asked again on the next tick");
        assert_eq!(l.due(&[5, 6, 7, 8], 2_000, 45_000), vec![8], "a newly owed record is asked at once, beside the ones in flight");
        assert_eq!(l.due(&[6, 7, 8], 46_000, 45_000), vec![6, 7], "an expired ask is due again (a want is never abandoned)");
        assert_eq!(l.due(&[6, 6, 9], 47_000, 45_000), vec![9], "an ordinal named twice in one want list is asked once");
    }

    /// The ledger is bounded: past ASK_RING asks the oldest is forgotten (and so is due again), never an unbounded set.
    #[test]
    fn the_ledger_holds_at_most_its_ring() {
        let mut l = AskLedger::default();
        let many: Vec<u64> = (0..(ASK_RING as u64 + 10)).collect();
        assert_eq!(l.due(&many, 0, 45_000).len(), many.len());
        assert_eq!(l.len(), ASK_RING, "the ring keeps only its newest ASK_RING asks");
        assert_eq!(l.due(&[0], 1, 45_000), vec![0], "an ask the ring forgot is due again");
        l.clear();
        assert!(l.is_empty());
    }
}
