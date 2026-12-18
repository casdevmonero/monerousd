// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⛔⛔ A-F213 / A-F265 — ONE MEMO OF VERIFIED PASSES (lane eco, 2026-12-07).
//!
//! WHY ONE TYPE: the block root's memo (A-F213, `tree_ssa::root_pass_or`) was the first special case of "a proof that verified off
//! the runtime lock is not verified again under it"; the spend wrapper's (A-F265, `absence_u::verify_spend`) is the second, so the
//! shape is one type every door shares (§2 SOUND: rebuilt at the second special case, never copied).
//!
//! THE BORROWED SHAPE: Bitcoin Core's script-execution cache (`g_scriptExecutionCache`, validation.cpp `CheckInputScripts`): a check
//! that passed once is remembered under a cryptographic key over EVERY input it read, and a later check of the same inputs reads the
//! key instead of running again. ONLY A PASS IS REMEMBERED: a refusal is computed afresh every time, so no entry can refuse anything,
//! and nothing is admitted that did not verify in full in this process.
//!
//! ROOT-LAYER: the repeated work is the verify itself, so the memo sits at the verify's own entry in usdm-agg (the layer that
//! PRODUCES the verdict): every reader of the verdict (the send door, the fold's re-check, the gossip pre-verifier) reads one memo,
//! and no reader keeps its own copy of a verdict.
//! MUST-STAY-GREEN: every refusal pin of the doors that use it (absence_u's u7 lying-prover and other-shape refusals, the A-F119
//! lying-prover pins, the flipped-byte TAMPER pin; tree_ssa's A-F213 root pins), since a refusal is never remembered.
//!
//! SOUND (a): the key is the caller's; each caller's key is blake3 under its own derive-key domain over every value its verify reads
//! (and the calling thread's simulator switch, so a double's pass never stands for a real verify). A different input is a different
//! key. AI RESISTANT (a): a lying prover's bytes are verified in full; they name a key no pass wrote. Admitting them through the memo
//! needs a blake3 collision (pillar 2's hash).
//! SCALE: constant whatever the height or the load: at most `max` keys of 32 B (4,096 keys = 128 KiB a memo); a full memo is emptied
//! and refills (it is a cache: it decides nothing, so emptying it costs one more full verify an entry, never a wrong answer).
//! MOVES: the lock is held for one set lookup or one insert, never across a verify.
//! A YEAR OF REORGS AND RESTARTS: nothing accumulates (bounded, process-local), nothing can disagree (each key names a pure
//! function's value over exactly its inputs), a restart empties it and the first check of each input runs in full, as before.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

/// A process-wide memo of keys whose verify PASSED, at most `max` of them, and a meter of the verifies it ran in full.
pub struct PassMemo {
    max: usize,
    runs: AtomicU64,
    keys: OnceLock<Mutex<HashSet<[u8; 32]>>>,
}

impl PassMemo {
    /// An empty memo of at most `max` keys (a `static`'s initializer).
    #[must_use]
    pub const fn new(max: usize) -> Self {
        Self { max, runs: AtomicU64::new(0), keys: OnceLock::new() }
    }

    // A poisoned lock means a panic elsewhere while the set was held: the set itself is a plain HashSet whose every state is valid
    // (a lookup or an insert never leaves it half-written), so reading it on is sound; at worst a key is missing and its verify runs.
    fn keys(&self) -> std::sync::MutexGuard<'_, HashSet<[u8; 32]>> {
        self.keys.get_or_init(|| Mutex::new(HashSet::new())).lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Verifies this memo ran in full (its misses): a meter for pins and the node's attribution lines, never a decision.
    #[must_use]
    pub fn runs(&self) -> u64 {
        self.runs.load(Ordering::Relaxed)
    }

    /// Whether a pass under `key` is remembered now (a pin's read; no door decides by it).
    #[must_use]
    pub fn remembers(&self, key: &[u8; 32]) -> bool {
        self.keys().contains(key)
    }

    /// `verify()`'s answer for the inputs `key` names: `true` at once when they verified before in this process; otherwise
    /// `verify()` runs (the lock NOT held) and only a PASS is remembered.
    pub fn pass_or(&self, key: [u8; 32], verify: impl FnOnce() -> bool) -> bool {
        if self.remembers(&key) {
            return true;
        }
        self.runs.fetch_add(1, Ordering::Relaxed);
        let ok = verify();
        if ok {
            let mut c = self.keys();
            if c.len() >= self.max {
                c.clear();
            }
            c.insert(key);
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::PassMemo;

    fn key(i: u8) -> [u8; 32] {
        [i; 32]
    }

    #[test]
    fn pass_memo_remembers_a_pass_never_a_refusal_and_stays_within_its_bound() {
        let m = PassMemo::new(2);
        let mut ran = 0u32;
        assert!(m.pass_or(key(1), || { ran += 1; true }));
        assert!(m.pass_or(key(1), || { ran += 1; true }));
        assert_eq!((ran, m.runs()), (1, 1), "⛔ a remembered pass was verified in full again");
        assert!(!m.pass_or(key(2), || { ran += 1; false }));
        assert!(!m.pass_or(key(2), || { ran += 1; false }));
        assert_eq!((ran, m.runs()), (3, 3), "⛔ a refusal was answered from the memo: it must be judged afresh each time");
        assert!(!m.remembers(&key(2)), "⛔ a refusal was remembered");
        assert!(m.pass_or(key(3), || true));
        assert!(m.remembers(&key(3)) && m.remembers(&key(1)), "two passes fit a memo of two");
        assert!(m.pass_or(key(4), || true));
        assert!(m.remembers(&key(4)) && !m.remembers(&key(1)) && !m.remembers(&key(3)), "⛔ a full memo was not emptied before it grew");
        assert!(!m.pass_or(key(1), || false), "⛔ an emptied key still answered without its verify");
    }
}
