// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ B4-ROW — THE SOLANA DEPOSIT WATCHER: a custodian reads what each one-time deposit account holds from ITS OWN Solana source
//! (EXTERNAL-CHAIN code, the twin of `eth_watch`, `xmr_watch` and `btc_watch`; audit docs/BRIDGE-ETH-WIRING-DEEP-AUDIT-20261128.md B4).
//!
//! WHAT THIS IS. The cache the deposit door reads for a Solana deposit, filled by this node's own reading of its own Solana source
//! (`sol::SolRpc`, this machine or a .onion only) on the watchers' shared cadence. Nothing here decides anything for the chain: a
//! mint is two thirds of the vault's bond, each from its own source, through the existing deposit door.
//!
//! "CONFIRMED" IS SOLANA'S OWN FINALITY. The matured figure is the account's lamports at the `finalized` commitment (a slot rooted by
//! Solana's own consensus), never below the last reading (the vault spends a deposit account only after its mint); what only
//! `confirmed` shows is PENDING: displayed, never minted on. The ledger counts lamports one for one (a coin ledger in lamports).
//!
//! §9.6 (a source, not a door). SCALE: one balance read per watched account per sweep; the set is the open deposits this node issued
//! or was asked to attest, removed at settlement. AI RESISTANT: (c) one machine, deliberately: a lying source misleads only its own
//! custodian, and one custodian mints nothing. PRIVATE: the source is never a clearnet endpoint.
//! BORROWED: THORChain's Bifrost observers; Solana's `finalized` commitment.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// The sweep cadence: the other watchers' (8 s).
const SWEEP_EVERY: Duration = Duration::from_secs(8);

#[derive(Default)]
struct DepositCache {
    want: BTreeSet<String>,
    seen: BTreeMap<String, (u64, u64)>,
}

fn cache() -> MutexGuard<'static, DepositCache> {
    // ⭐ ONE CACHE PER PROCESS (lane sim-mesh, 2026-12-08): in the mesh the SIMULATED process's own (`process_ctx::PerProcess`).
    static CACHE: crate::process_ctx::PerProcess<Mutex<DepositCache>> = crate::process_ctx::PerProcess::new();
    let m = CACHE.get_or_init(|| Mutex::new(DepositCache::default()));
    match m.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The one spelling the cache keys by: a Solana account's Base58 text, re-encoded from its 32 bytes, or `None`.
#[must_use]
pub fn key_of(address: &str) -> Option<String> {
    crate::sol::parse_address(address.trim()).map(|k| crate::sol::address(&k))
}

/// Register a deposit account for sweeping. Only a well-formed Solana account is sweep work.
pub fn watch_issued_reserve(address: &str) -> bool {
    let Some(k) = key_of(address) else {
        eprintln!("[sol-watch] ⛔ REFUSED a reserve-watch registration: not a Solana account. Nothing added to the sweep.");
        return false;
    };
    cache().want.insert(k);
    true
}

/// Retire an account once its deposit settled.
pub fn retire_reserve_watch(address: &str) {
    if let Some(k) = key_of(address) {
        let mut c = cache();
        c.want.remove(&k);
        c.seen.remove(&k);
    }
}

/// ⭐ A-F351 — retire the watch of the deposit whose replay id is `d` (`peg::deposit_id_for_reserve_address` of its account's
/// Base58 text, the one spelling 32 bytes have and the key this cache holds) once the chain applied its sweep's release
/// (`Node::apply_release_confirm`): its matured figure, never below what the account once showed, leaves with it, so a later
/// request at that account is judged on what it holds now. Work: one hash per watched account (the open deposits).
pub fn retire_deposit_id(d: &[u8; 32]) {
    let mut c = cache();
    let hit: Vec<String> = c.want.iter().chain(c.seen.keys()).filter(|k| crate::peg::deposit_id_for_reserve_address(k.as_str()) == *d).cloned().collect();
    for k in hit {
        c.want.remove(&k);
        c.seen.remove(&k);
    }
}

/// (matured lamports, pending lamports) this node's own source last showed at `address`; `None` for an account never read.
#[must_use]
pub fn confirmed_pending_cached(address: &str) -> Option<(u64, u64)> {
    cache().seen.get(&key_of(address)?).copied()
}

/// One reading: matured from the finalized balance (never below `before`), pending from `confirmed` above it.
#[must_use]
pub fn reading(before: u64, finalized: u64, confirmed: u64) -> (u64, u64) {
    (finalized.max(before), confirmed.saturating_sub(finalized))
}

/// ONE sweep of every watched account from `rpc` into the cache; an account whose reading fails keeps what it had.
pub fn sweep_now(rpc: &crate::sol::SolRpc) {
    let want: Vec<String> = cache().want.iter().cloned().collect();
    for k in want {
        let (Ok(fin), Ok(conf)) = (rpc.balance(&k, "finalized"), rpc.balance(&k, "confirmed")) else { continue };
        let mut c = cache();
        if !c.want.contains(&k) {
            continue;
        }
        let before = c.seen.get(&k).map_or(0, |s| s.0);
        c.seen.insert(k, reading(before, fin, conf));
    }
}

/// Start the self-maintaining sweep exactly once. A node with no Solana source sweeps nothing. Idempotent.
pub fn start_deposit_watch() {
    // ⭐ ONE WATCHER PER PROCESS, running AS that process (lane sim-mesh, 2026-12-08; `process_ctx`).
    static STARTED: crate::process_ctx::PerProcess<std::sync::atomic::AtomicBool> = crate::process_ctx::PerProcess::new();
    if STARTED.get_or_init(|| std::sync::atomic::AtomicBool::new(false)).swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let pctx = crate::process_ctx::ProcessCtx::capture();
    std::thread::spawn(move || loop {
        pctx.adopt(); // every pass runs as the process that started the watcher (idempotent; a daemon: no-op)
        if !cache().want.is_empty() {
            if let Some(rpc) = crate::sol::SolRpc::from_env() {
                sweep_now(&rpc);
            }
        }
        crate::process_ctx::nap(SWEEP_EVERY);
    });
}

/// TEST-ONLY: plant a reading.
#[cfg(any(test, feature = "bridge-test-oracle"))]
pub fn inject_confirmed_for_test(address: &str, lamports: u64) {
    if let Some(k) = key_of(address) {
        let mut c = cache();
        c.want.insert(k.clone());
        c.seen.insert(k, (lamports, 0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ B4-ROW PIN — WHAT A SOLANA DEPOSIT COUNTS IS WHAT SOLANA MADE FINAL: only the finalized balance matures; what only
    /// `confirmed` shows is pending; a spend after the mint keeps the matured figure; only a Solana account is sweep work, and an
    /// unread account is unconfirmed, not zero.
    /// TWO-PARTY-REVIEWED: one custodian's cache by nature; the cross-node claim is the sol-bridge check (row B4-ROW).
    #[test]
    fn a_solana_deposit_matures_only_at_solanas_finalized_commitment() {
        assert_eq!(reading(0, 5, 5), (5, 0));
        assert_eq!(reading(0, 0, 3), (0, 3), "⛔ seen only at confirmed: pending, never matured");
        assert_eq!(reading(5, 0, 0), (5, 0), "a spend after the mint is not a vanished deposit");
        assert!(!watch_issued_reserve("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"), "⛔ not a Solana account");
        let acct = crate::sol::address(&[7u8; 32]);
        assert_eq!(confirmed_pending_cached(&acct), None, "unread is unconfirmed");
        inject_confirmed_for_test(&acct, 9);
        assert_eq!(confirmed_pending_cached(&acct), Some((9, 0)));
        retire_reserve_watch(&acct);
        assert_eq!(confirmed_pending_cached(&acct), None);
    }
}
