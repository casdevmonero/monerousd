// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! The ledger defines asset kinds. Only node core can reach every coin's watcher.
//! Both operations dispatch on the same registry enum. No address or payment
//! history is stored here. Issuance and a validated status lookup use the same
//! registration after restart, and applying the mint retires the watch.

use crate::bridge_assets::AddressKind;

pub trait DepositWatch {
    fn watch(self, address: &str) -> bool;
    fn retire(self, address: &str);
}

impl DepositWatch for AddressKind {
    /// ⛔ A-F352 — THE ONE REGISTRAR BY KIND: this node commits to watch `address` with this kind's watcher (each validates the
    /// string at its own door). Called only where the address is this node's business: issued by it (`Node::deposit_address_of`)
    /// or re-derived under the deposit's blind (`/btc_deposit_status`). Returns whether it is now watched. A new kind does not
    /// compile here until it has a watcher.
    fn watch(self, address: &str) -> bool {
        match self {
            AddressKind::NativeRest => crate::btc_watch::watch_issued_reserve(address),
            AddressKind::Monero => crate::xmr_watch::watch_issued_reserve(address),
            AddressKind::Ethereum => crate::eth_watch::watch_issued_reserve(address),
            AddressKind::Solana => crate::sol_watch::watch_issued_reserve(address),
            AddressKind::Zcash => crate::zec_watch::watch_issued_reserve(address),
        }
    }

    /// ⭐ A-F351 — THE ONE RETIREMENT BY KIND, the registrar's twin: this node stops watching `address` (its deposit minted) with this
    /// kind's watcher, its last reading with it. The mint's apply calls it (`Node::advance_custodian_opening_from_delta`); it named four
    /// watchers by hand and left the fifth (Zcash) watching every minted deposit for the life of the process. A new kind does not
    /// compile here until its watcher can retire.
    fn retire(self, address: &str) {
        match self {
            AddressKind::NativeRest => crate::btc_watch::retire_reserve_watch(address),
            AddressKind::Monero => crate::xmr_watch::retire_reserve_watch(address),
            AddressKind::Ethereum => crate::eth_watch::retire_reserve_watch(address),
            AddressKind::Solana => crate::sol_watch::retire_reserve_watch(address),
            AddressKind::Zcash => crate::zec_watch::retire_reserve_watch(address),
        }
    }
}
