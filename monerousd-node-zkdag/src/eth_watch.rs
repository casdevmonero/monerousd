// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ B3-E3c — THE ETHEREUM DEPOSIT WATCHER: a custodian reads what each one-time deposit address holds from ITS OWN
//! Ethereum node (EXTERNAL-CHAIN code, the Ethereum twin of `btc_watch` and `xmr_watch`; audit
//! docs/BRIDGE-ETH-WIRING-DEEP-AUDIT-20261128.md E3c).
//!
//! WHAT THIS IS. The cache the deposit door reads for an Ethereum deposit, filled by this node's own reading of its own
//! Ethereum source (`eth_rpc::EthRpc`, this machine or a .onion only) on the watchers' shared cadence. Nothing here
//! decides anything for the chain: a mint is two thirds of the vault's bond, each from its own source, through the
//! existing deposit door. ROOT-LAYER: the figure is PRODUCED here, by the source read, and only read elsewhere.
//!
//! "CONFIRMED" IS ETHEREUM'S OWN FINALITY. The matured figure is the address's balance at the `finalized` block (the
//! block Ethereum's own consensus made final; reverting it costs a third of Ethereum's stake), so no value-over-reward
//! confirmation count is needed on top. What only `latest` shows is PENDING: displayed, never minted on.
//! A finalized balance never falls except when the vault sweeps the address, which the payout lane does only after the
//! deposit minted; the matured figure kept is therefore the highest finalized reading, so a sweep never reads as a
//! deposit that vanished.
//!
//! UNITS. The ledger counts gwei (`eth_vault::WEI_PER_ATOM`); a reading is credited `wei / 10^9` atoms rounded DOWN,
//! the remainder staying in the vault as surplus no ledger counts (`eth_vault::atoms_of_wei`).
//!
//! §9.6 (this is a source, not a door). SCALE: one balance read per watched address per sweep; the set is one row per
//! OPEN deposit this node issued or was asked to attest, removed at settlement (`retire_reserve_watch`), so it is a
//! function of the deposits in flight, never of the bonded set or height. AI RESISTANT: (c) one machine, deliberately:
//! a lying source misleads only its own custodian, and one custodian mints nothing. PRIVATE: the source is never a
//! clearnet endpoint (`eth_rpc::EthRpc::at`), so no outside party learns the deposit addresses.
//! BORROWED: THORChain's Bifrost observers (each node reads the foreign chain itself); Ethereum's `finalized` tag.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use crate::eth_rpc::EthRpc;

/// The sweep cadence: the Bitcoin and Monero watchers' own (`xmr_watch::SWEEP_EVERY`, 8 s).
const SWEEP_EVERY: Duration = Duration::from_secs(8);

#[derive(Default)]
struct DepositCache {
    /// the watched one-time addresses, lower-case `0x…`
    want: BTreeSet<String>,
    /// per address: (matured atoms = the highest finalized reading, pending atoms = latest above finalized)
    seen: BTreeMap<String, (u64, u64)>,
}

fn cache() -> MutexGuard<'static, DepositCache> {
    // ⭐ ONE CACHE PER PROCESS (lane sim-mesh, 2026-12-08): in the mesh the SIMULATED process's own (`process_ctx::PerProcess`).
    static CACHE: crate::process_ctx::PerProcess<Mutex<DepositCache>> = crate::process_ctx::PerProcess::new();
    let m = CACHE.get_or_init(|| Mutex::new(DepositCache::default()));
    // a poisoned lock still holds this node's own last readings; take it as it stands (the twins' rule)
    match m.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The one spelling the cache keys by: a well-formed, non-zero Ethereum address in lower case, or `None`.
#[must_use]
pub fn key_of(address: &str) -> Option<String> {
    let a = crate::eth_vault::parse_address(address.trim())?;
    Some(crate::eth_vault::address_text(&a).to_lowercase())
}

/// Register a deposit's one-time address for sweeping. VALIDATED AT THE DOOR: only a well-formed Ethereum address is
/// sweep work; anything else registers nothing.
pub fn watch_issued_reserve(address: &str) -> bool {
    let Some(k) = key_of(address) else {
        eprintln!("[eth-watch] ⛔ REFUSED a reserve-watch registration: not an Ethereum address. Nothing added to the sweep.");
        return false;
    };
    cache().want.insert(k);
    true
}

/// Retire an address once its deposit settled: what keeps the sweep a function of the open deposits.
pub fn retire_reserve_watch(address: &str) {
    if let Some(k) = key_of(address) {
        let mut c = cache();
        c.want.remove(&k);
        c.seen.remove(&k);
    }
}

/// ⭐ A-F351 — retire the watch of the deposit whose replay id is `d` (`peg::deposit_id_for_reserve_address` of its EIP-55 text,
/// the one spelling a mint takes) once the chain applied its sweep's release (`Node::apply_release_confirm`): its matured figure,
/// never below what the address once showed, leaves with it, so a later request at that address is judged on what it holds now,
/// never on the swept deposit. Work: one hash per watched address (the open deposits).
pub fn retire_deposit_id(d: &[u8; 32]) {
    let id_of = |k: &str| crate::eth_vault::parse_address(k).map(|a| crate::peg::deposit_id_for_reserve_address(&crate::eth_vault::address_text(&a)));
    let mut c = cache();
    let hit: Vec<String> = c.want.iter().chain(c.seen.keys()).filter(|k| id_of(k.as_str()) == Some(*d)).cloned().collect();
    for k in hit {
        c.want.remove(&k);
        c.seen.remove(&k);
    }
}

/// (matured atoms, pending atoms) this node's own source last showed at `address`; `None` for an address it has never
/// read — unread is unconfirmed, never zero by default.
#[must_use]
pub fn confirmed_pending_cached(address: &str) -> Option<(u64, u64)> {
    cache().seen.get(&key_of(address)?).copied()
}

/// One reading of one address: (matured, pending) atoms from the finalized and latest balances, the matured figure
/// never below `before` (a sweep after the mint is not a vanished deposit). `None` for an over-range reading.
#[must_use]
pub fn reading(before: u64, finalized_wei: u128, latest_wei: u128) -> Option<(u64, u64)> {
    let matured = crate::eth_vault::atoms_of_wei(finalized_wei)?.max(before);
    let above = latest_wei.saturating_sub(finalized_wei);
    let pending = crate::eth_vault::atoms_of_wei(above)?;
    Some((matured, pending))
}

/// ONE sweep of every watched address from `rpc` into the cache: the thread's body and the one writer of the cache.
/// An address whose reading fails keeps what it had (an unanswered read is no figure, and never a zero written over
/// one).
pub fn sweep_now(rpc: &EthRpc) {
    let want: Vec<String> = cache().want.iter().cloned().collect();
    for k in want {
        let Some(a) = crate::eth_vault::parse_address(&k) else { continue };
        let (Ok(fin), Ok(latest)) = (rpc.balance_finalized(&a), rpc.balance_latest(&a)) else {
            continue;
        };
        let mut c = cache();
        if !c.want.contains(&k) {
            continue; // retired while it was read
        }
        let before = c.seen.get(&k).map_or(0, |s| s.0);
        if let Some(r) = reading(before, fin, latest) {
            c.seen.insert(k, r);
        }
    }
}

/// Start the self-maintaining sweep exactly once. A node with no Ethereum source (`MONEROUSD_ETH_RPC_URL`) sweeps
/// nothing. Idempotent.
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
            if let Some(rpc) = EthRpc::from_env() {
                sweep_now(&rpc);
            }
        }
        crate::process_ctx::nap(SWEEP_EVERY);
    });
}

/// TEST-ONLY (dev builds and the `bridge-test-oracle` feature, compiled out of a release): plant a reading.
#[cfg(any(test, feature = "bridge-test-oracle"))]
pub fn inject_confirmed_for_test(address: &str, atoms: u64) {
    if let Some(k) = key_of(address) {
        let mut c = cache();
        c.want.insert(k.clone());
        c.seen.insert(k, (atoms, 0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ E3c PIN — WHAT AN ETHEREUM DEPOSIT COUNTS IS WHAT ETHEREUM MADE FINAL: gwei rounded down; what only `latest`
    /// shows is pending and never matured; a sweep after the mint (the finalized balance falling to 0) keeps the matured
    /// figure; only an Ethereum address is sweep work, and an unread address is unconfirmed, not zero.
    #[test]
    fn an_ethereum_deposit_matures_only_at_ethereums_finalized_block() {
        let g = crate::eth_vault::WEI_PER_ATOM;
        assert_eq!(reading(0, 5 * g + 7, 5 * g + 7), Some((5, 0)), "gwei, rounded down");
        assert_eq!(reading(0, 0, 3 * g), Some((0, 3)), "⛔ seen only at latest: pending, never matured");
        assert_eq!(reading(5, 0, 0), Some((5, 0)), "a sweep after the mint is not a vanished deposit");
        assert_eq!(reading(5, 8 * g, 9 * g), Some((8, 1)));
        assert!(!watch_issued_reserve("bc1qnotethereum"), "⛔ not an Ethereum address");
        assert!(!watch_issued_reserve("0x0000000000000000000000000000000000000000"), "⛔ the zero address");
        assert_eq!(confirmed_pending_cached("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"), None, "unread is unconfirmed");
        inject_confirmed_for_test("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", 9);
        assert_eq!(confirmed_pending_cached("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"), Some((9, 0)), "one key whatever the case");
        retire_reserve_watch("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
        assert_eq!(confirmed_pending_cached("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"), None);
    }
}
