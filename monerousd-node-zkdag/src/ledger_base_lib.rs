// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! `usdm-ledger-base` — the ledger's modules that depend on nothing in its knot (docs/LEDGER-CRATE-SPLIT-DEEP-AUDIT-20261129.md).
//! Files stay in `src/`; this root declares them and `ledger_lib.rs` re-exports each at its old path, so `crate::<module>`
//! and `usdm_ledger::<module>` name the same items as before. Written by `scratchpad/ledger_split.py apply`; a module is
//! here only while every import it makes, tests included, is of another module here.
#![cfg_attr(feature = "test-hooks", allow(dead_code, unused_imports))]

// ⭐ every `eprintln!` / `println!` of this crate goes through node_log (lane sim-mesh, 2026-12-08): a simulated node's lines
// reach ITS OWN log; a daemon's reach its stderr / stdout as before. Declared first so the shadow is in scope for every module.
#[macro_use]
mod log_shadow;

pub mod btc_filter; // §22 6: the bundled Bitcoin watcher's core — BIP 157/158 filters, PoW + retarget, three-peer agreement
pub mod btc_p2p; // §22 6: the bundled Bitcoin watcher's wire — framing, BIP 157 messages, witness blocks, SOCKS5 to onion
pub mod budget_clock; // PERF TIER step 1: per-tick work budgets read wall time on a daemon, CPU time on a simulated node
pub mod contract_state; // §BR-12 L1: the ONE contract-state root (a depth-256 Poseidon2 sparse map, the node holds the root alone)
pub mod custody_vaults; // ⭐ SAFE AT SCALE — the bonded set cut into custody committees of 8 to 16 (stage V1: the function and its invariants)
pub mod defi_clear; // §BR-15 — the batch clearing rule and its threshold computation (a measured prototype; no door opened)
pub mod defi_mpc_net; // §BR-15 §18.9 — one custodian's own MPC engine: its share only, its own randomness, its links to the others
pub mod fixed;
pub mod hash;
pub mod ion_pool; // IonSwap pools: the arithmetic of a block's batch, shares, the launch curve and the fee split (no door yet; docs/IONSWAP-POOLS-SPEC-20261110.md)
pub mod keep_awake; // §22 7: the OS keep-awake a validator holds with its operator's consent, while seated
pub mod keystore; // custody keys sealed at rest under the operator passphrase (EIP-2335 shape, Balloon-blake3 + EtM)
pub mod lifecycle;
pub mod local_origin; // DB-374: the local HTTP servers answer only the user's own software (Host / Origin / Sec-Fetch-Site)
pub mod log_cap; // a node bounds its own stderr on disk (2026-09-03: unbounded launchd logs)
pub mod net;
pub mod node_log; // ⭐ the node's log line: a simulated process's own file, else this process's stderr/stdout (lane sim-mesh)
pub mod nf_oblivious;
#[path = "node_paths.rs"]
pub mod node_files; // DB-341: the one state directory and served port every per-node file is named through (below the node)
pub mod omr;
pub mod oscall; // lane d 2026-10-27: every OS call through a safe wrapper crate — no `unsafe` in the shipping tree
pub mod peg_arith;
pub mod penv; // ⭐ the node's ONE environment reader: a simulated process's own environment, else this process's (lane sim-mesh)
pub mod pir_ypir; // DB-223 §12i YPIR+SP hint-free payload PIR — standalone, nothing wired yet
pub mod price_history;
pub mod quorum_math; // the two-thirds thresholds of every bonded tally: exact, Kani-proven (kani-proofs)
pub mod shamir; // §BR-5: Shamir secret sharing over GF(2^8) — the cash-out ticket key, t = ceil(2n/3) of custody
pub mod spend_frontier;
#[cfg(any(test, feature = "bridge-test-oracle"))]
pub mod test_ports; // 2026-10-27 — per-instance loopback port blocks for the external processes a test raises (Bitcoin Core test_framework shape)
pub mod validator_activity; // §22: activity as chain state, bench from selection, 7-day unbond, uptime pay, operator-first slash
pub mod vdf_clock;
