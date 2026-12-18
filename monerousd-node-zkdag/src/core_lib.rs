// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! **THE NODE CORE — `node` and everything it needs, as its own crate BELOW the runtime, the RPC and the suites.**
//!
//! User 2026-11-29: "split it quickly and efficiently as possible so test are minutes". The ledger split's own technique:
//! no file moves. This root declares, in the shared `src/`, the modules `node` needs (persistence, sync, the canonical
//! chain, the custody lanes, the transport stack); `usdmd-node` (`lib.rs`) keeps `node_runtime`, `rpc_http`, the binary and
//! every suite, and re-exports these at their old paths. An edit above this line of the stack no longer recompiles `node`.
//! A NEW MODULE goes in the LOWEST crate its imports allow (`scratchpad/crate_graph.py --layers` places it and the
//! landing gate holds the layering): that is what keeps test builds fast as the tree grows.
//! Test hooks cross the boundary as they do for the ledger: the feature `test-hooks` makes `build.rs` set `cfg(test)`.
#![allow(unused_imports)]

// ⭐ FIRST, before every module: `eprintln!` is the node's log line (see `log_shadow.rs`; the ledger root declares the same).
#[macro_use]
mod log_shadow;

#[path = "node_runtime_base.rs"]
pub mod node_runtime; // the meters, the catch-up depth and the pure page helpers the core takes from the runtime
#[path = "rpc_http_base.rs"]
pub mod rpc_http; // the letter relay's state, the JSON field readers and the hex decoder the core takes from the RPC file
#[cfg(test)]
pub mod test_census { // the recorders production `#[cfg(test)]` hooks call (the upper crate adds the simulator's)
    pub mod vacuity {
        pub use usdm_ledger::test_census::vacuity::*;
    }
    // A lane can settle several rounds in a single relay tick. Publish
    // each observed result to this worker's scoped test listener before
    // the next round can replace the lane's last-sale view.
    #[cfg(feature = "pins-harness")]
    pub mod payouts {
        #[derive(PartialEq, Eq)]
        pub enum DirectSale {
            Ether(crate::eth_payout::FinalSale),
            Solana(crate::sol_payout::FinalSale),
            Zcash(crate::zec_payout::FinalSale),
        }

        pub type PayoutObserver = std::sync::Arc<dyn Fn(usize, DirectSale) + Send + Sync>;

        thread_local! {
            static ACTIVE: std::cell::RefCell<Option<(usize, PayoutObserver)>> = const { std::cell::RefCell::new(None) };
        }

        pub fn during_tick(peer: usize, observer: &PayoutObserver, tick: impl FnOnce()) {
            struct Restore(Option<(usize, PayoutObserver)>);
            impl Drop for Restore {
                fn drop(&mut self) {
                    ACTIVE.with(|v| v.replace(self.0.take()));
                }
            }
            let _scope = Restore(ACTIVE.with(|v| v.replace(Some((peer, observer.clone())))));
            tick();
        }

        pub fn observed(sale: DirectSale) {
            ACTIVE.with(|cell| {
                if let Some((i, listener)) = cell.borrow().as_ref() {
                    listener(*i, sale);
                }
            });
        }
    }
    /// node.rs and its production submodules as one text, read from the shared `src/` whichever crate's tests ask.
    #[must_use]
    pub fn node_production_source() -> Option<String> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../src");
        let node = std::fs::read_to_string(format!("{dir}/node.rs")).ok()?;
        let mut all = node.clone();
        let lines: Vec<&str> = node.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim();
            let decl = t.strip_prefix("#[cfg(test)] ").unwrap_or(t);
            let Some(name) = decl.strip_prefix("mod ").or_else(|| decl.strip_prefix("pub mod ")).or_else(|| decl.strip_prefix("pub(crate) mod ")).and_then(|r| r.strip_suffix(';')) else {
                continue;
            };
            let mut test = t.starts_with("#[cfg(test)]");
            let mut j = i;
            while j > 0 && lines[j - 1].trim().starts_with("#[") {
                j -= 1;
                let a = lines[j].trim();
                test |= a == "#[cfg(test)]" || a.starts_with("#[cfg(all(test");
            }
            if !test {
                if let Ok(sub) = std::fs::read_to_string(format!("{dir}/node/{name}.rs")) {
                    all.push('\n');
                    all.push_str(&sub);
                }
            }
        }
        Some(all)
    }
}

pub use usdm_ledger::block;
pub mod block_window;
pub use usdm_ledger::consensus;
pub use usdm_ledger::dag;
pub use usdm_ledger::fixed;
pub use usdm_ledger::ghostdag;
pub use usdm_ledger::hash;
pub use usdm_ledger::note_transition;
/// ⭐⭐⭐ DB-223 — the block's MEMBERSHIP TRANSITION: one aggregate over the spends' member-path carriers, proving every
/// spend input is a leaf under an anchor the door checks against its own ring, naming no record.
pub use usdm_ledger::member_transition;
pub use usdm_ledger::verify_cache; // a block's transition proofs verify once per node (Bitcoin's script-execution cache)
pub mod spend_evidence; // §22c: every node verifies every spend a block states, itself (Bitcoin's ConnectBlock)
pub mod agg_root; // the level aggregate, milestone 2: the node's one seam to the proof tree (a peer holds statements + one root a block)
/// ⭐ DB-223 — the WALLET's member witness book: a depth-64 path per owned note, captured at arrival and kept current
/// from the public path-refresh stream, and the member-path carrier a spend attaches (one spelling for wallet + pins).
pub mod member_witness;
pub use usdm_ledger::window_index;
pub use usdm_ledger::mempool;
pub use usdm_ledger::miner;
pub use usdm_ledger::net;
pub use usdm_ledger::params;
pub use usdm_ledger::{node_log, penv, process_ctx}; // ⭐ the simulated process's log, environment and context (lane sim-mesh)
pub use usdm_ledger::refusal_said;
pub use usdm_ledger::relay;
pub mod transport;
pub use usdm_ledger::account_da;
pub use usdm_ledger::address;
#[cfg(feature = "arti-onion")]
pub mod arti_transport;
/// MonerousD's own post-quantum mix layer: a separate anonymous transport that replaces Tor while Tor is down.
#[cfg(feature = "arti-onion")]
pub mod pqmix;
/// Buy-USDm atomic-swap BRIDGE: real threshold-custodied taproot deposit address (secp256k1, bridge
/// endpoint) + the sound PQ t-of-n threshold mint (`authorize_mint`) the whole swap is proven against.
pub use usdm_ledger::bridge;
pub use usdm_ledger::bridge_assets; // THE ONE TABLE OF BRIDGE COINS: every door, route, wallet and app reads which coins the bridge holds from here
pub mod deposit_watch;
/// REAL Bitcoin deposit watcher (bridge endpoint): each validator independently reads the external chain's
/// confirmed-balance data for the reserve address, so USDm mints ONLY after a real on-chain deposit confirms.
pub use usdm_ledger::btc_watch;
pub use usdm_ledger::btc_tx; // DB-121 — the Bitcoin exit leg: k-of-n OP_CHECKSIGADD custody script, taproot output, BIP-341 sighash, witness
pub mod btc_payout; // DB-121 — the Bitcoin payout lane: proposals, independent custodian signatures, broadcast, observed settlement
#[cfg(any(test, feature = "bridge-test-oracle"))]
pub use usdm_ledger::btc_sim; // §NETSIM-LAUNCH — the SIMULATED Bitcoin (Core regtest semantics on the sim clock) every bridge flow runs against in netsim
#[cfg(any(test, feature = "bridge-test-oracle"))]
pub mod xmr_sim; // §NETSIM-LAUNCH — the SIMULATED Monero (k-of-n custody wallets, 10-block lock, reorgs on the sim clock) behind xmr_rpc's Sim arm
#[cfg(any(test, feature = "bridge-test-oracle"))]
pub use usdm_ledger::test_ports; // 2026-10-27 — per-instance loopback port blocks for the external processes a test raises (Bitcoin Core test_framework shape)
pub mod xmr_rpc; // DB-121x — the custodian's own monero-wallet-rpc / monerod over JSON-RPC (external-chain endpoint)
pub mod xmr_custody; // DB-121x — the bonded set's k-of-n Monero multisig wallet, formed over the mesh; the address any node serves
pub mod xmr_payout; // DB-121x — the Monero payout lane: sync, proposal, sequential signatures, submit, observed settlement
pub mod xmr_sweep; // SAFE AT SCALE stage three (A-F20) — a replaced custody key's Monero wallet is swept to the vault's current key
pub use usdm_ledger::clue_registry;
pub use usdm_ledger::cover;
pub use usdm_ledger::da;
pub use usdm_ledger::oscall; // lane d 2026-10-27: every OS call through a safe wrapper crate — no `unsafe` in the shipping tree
pub use usdm_ledger::log_cap; // a node bounds its own stderr on disk (2026-09-03: unbounded launchd logs)
pub use usdm_ledger::budget_clock; // PERF TIER step 1: per-tick work budgets read wall time on a daemon, CPU time on a simulated node
pub use usdm_ledger::local_origin; // DB-374: the local HTTP servers answer only the user's own software (Host / Origin / Sec-Fetch-Site)
#[cfg(test)]
pub mod consensus_corpus; // the FROZEN-CONSENSUS corpus: Bitcoin's IBD replay made explicit for an O(1)-jump node
pub use usdm_ledger::decider;
pub use usdm_ledger::directory;
/// DSOL v2 — the node's post-quantum, 100%-private smart-contract layer (the language custom tokens,
/// NFTs, AMM pools, and wrapped coins are written in). PQ at every layer by construction; proven, not
/// asserted, via `dsol::dsol_layer_manifest`.
pub use usdm_ledger::dsol;
pub use usdm_ledger::faucet;
pub use usdm_ledger::governance;
pub use usdm_ledger::letter;
pub use usdm_ledger::liquidation; // THE COLLATERAL LIQUIDATION LANE — the aggregate-ratio invariant + the crash simulation
pub use usdm_ledger::decoy_tx; // §BR-8 B8-a: conditional decoys — the batch booking and the return
pub use usdm_ledger::debt_units; // §BR-4/§BR-7: borrowing against Bitcoin as standard debt units (public cell counts, band epochs)
pub use usdm_ledger::unit_open_tx; // §BR-4 B4-2: one debt unit opened against one co-signed Bitcoin deposit (Class::UnitOpen)
pub use usdm_ledger::unit_close_tx; // §BR-4 B4-3: one debt unit closed — debt burned, collateral returned in payout pieces (Class::UnitClose)
pub use usdm_ledger::pot_fill_tx; // §BR-3 17.5 layer 1: the repayment pot sold at the floor, its proceeds retired by custody
pub use usdm_ledger::theft_repayment_tx; // §BR-3 17.5: a custody theft repaid in layers (pot, buffer, pool, haircut) as a chain object
pub use usdm_ledger::liquidation_tx; // A LIQUIDATION IS A CHAIN OBJECT — the block-carried form of a collateral re-mark
pub use usdm_ledger::wrapped_asset_tx;
pub use usdm_ledger::wrapped_mint_tx; // A WRAPPED MINT IS A CHAIN OBJECT — the note AND the peg transition, on one object
pub use usdm_ledger::order_book; // resting orders in DA/gossip — the DEX book, never consensus state
pub use usdm_ledger::order_fill_tx; // A FILL IS A TRANSACTION — the on-chain form of a DEX trade
pub use usdm_ledger::chain_object; // WHAT THE MEMPOOL MAY CARRY — one place naming every consensus object class
pub use usdm_ledger::asset_tx;
pub use usdm_ledger::contract_state; // §BR-12 L1: the ONE contract-state root (a depth-256 Poseidon2 sparse map, the node holds the root alone)
pub mod dsol_deploy_tx { // the ledger's module, with the fixtures `node`'s pins build (the node's own wrapper adds its tests)
    pub use usdm_ledger::dsol_deploy_tx::*;
    #[cfg(test)]
    #[path = "fixtures_node_tests.rs"]
    pub mod fixtures;
}
pub use usdm_ledger::dir_entry_tx; // audit F15: a directory entry reaches the chain only as an object that pays for its bytes (Class::DirEntry, byte 53)
pub mod dsol_call_tx { // the ledger's module, with the fixtures `node`'s pins build (the node's own wrapper adds its tests)
    pub use usdm_ledger::dsol_call_tx::*;
    #[cfg(test)]
    #[path = "fixtures_node_tests.rs"]
    pub mod fixtures;
}
pub mod dsol_fee_update_tx { // the ledger's module, with the fixtures `node`'s pins build (the node's own wrapper adds its tests)
    pub use usdm_ledger::dsol_fee_update_tx::*;
    #[cfg(test)]
    #[path = "fixtures_node_tests.rs"]
    pub mod fixtures;
}
pub use usdm_ledger::bridge_credit_tx;
pub use usdm_ledger::lifecycle;
pub use usdm_ledger::merkle;
pub use usdm_ledger::mix;
pub use usdm_ledger::names;
pub use usdm_ledger::nf_oblivious;
pub use usdm_ledger::nf_evidence;
pub use usdm_ledger::join_proof;
pub use usdm_ledger::nf_sparse;
pub mod canon_chain; // A-F114 phase 2: the canonical tag chain a constant node holds (hash chain, never a sum)
pub mod node;
pub use usdm_ledger::note_scan;
pub use usdm_ledger::nullifier_tree;
pub use usdm_ledger::oli; // Oblivious Locator Index — sub-second cold restore (address-carried locators + LWE-PIR lookup)
pub use usdm_ledger::pir_ypir; // DB-223 §12i YPIR+SP hint-free payload PIR — standalone, nothing wired yet
pub use usdm_ledger::respend; // DB-358: first spender of a nullifier in canonical order counts; decided at the record fold
pub use usdm_ledger::keystore; // custody keys sealed at rest under the operator passphrase (EIP-2335 shape, Balloon-blake3 + EtM)
/// Packed-LWE OMR DETECTION-CLUE primitive — the ONE implementation the whole ecosystem links. It lives in the
/// NODE crate because it is protocol crypto and the dependency direction is wallet → node (the wallet cannot be
/// the source without inverting that). The wallet re-exports THIS module, so a clue sealed by any sender is
/// detected identically by the desktop wallet, the iPhone in-process node, and the daemon — no second copy to
/// drift. Its whole purpose is making detection cost O(owned) instead of O(chain).
pub use usdm_ledger::omr;
pub mod peer_directory;
/// Pure peg arithmetic (withdrawal fee curve) — zero-dep, Kani-provable.
pub use usdm_ledger::peg_arith;
/// Bidirectional PEG reserve ledger: peg-in (mint) + peg-out (burn/redeem) for BTC + XMR, threshold-gated,
/// with the solvency + conservation (funds-can't-be-lost) invariants adversarially proven.
pub use usdm_ledger::peg;
pub use usdm_ledger::peg_in_tx;
pub use usdm_ledger::peg_attest; // THE PEG-IN ATTESTATION LANE — a t-of-n custody quorum gathers its signatures over gossip
pub use usdm_ledger::peg_out_tx;
pub use usdm_ledger::peg_pool; // DB-112 — the PQ peg pool: ladder denominations, CoinJoin-shaped batches, derived sequence
pub use usdm_ledger::defi_batch;
pub use usdm_ledger::defi_clear; // §BR-15 — the batch clearing rule and its threshold computation (a measured prototype; no door opened)
pub use usdm_ledger::defi_earn; // ⭐ EARN — the providers' arithmetic: the Earn batch number, the roots on the tick grid, deposit and withdrawal terms
pub use usdm_ledger::ion_pool_tx;
pub use usdm_ledger::ion_pool; // IonSwap pools: the arithmetic of a block's batch, shares, the launch curve and the fee split (no door yet; docs/IONSWAP-POOLS-SPEC-20261110.md)
pub use usdm_ledger::defi_handover; // §BR-15 §18.11 — the custody handover: the pool re-shared to the bonded custody set, as shares throughout
pub use usdm_ledger::defi_launch; // §BR-15 §18.3 — the keyless launch position: the genesis book from the set-aside's remainder, verified at boot
pub use usdm_ledger::launch_gen; // `usdmd-node launch-gen`: the launch files made by the node itself (lane eco 2026-12-06)
pub use usdm_ledger::defi_mpc_net; // §BR-15 §18.9 — one custodian's own MPC engine: its share only, its own randomness, its links to the others
pub use usdm_ledger::defi_custody;
pub mod defi_lane; // §BR-15 §18.9 — the DeFi custodian lane: handshake, engine messages and parts over gossip; its file; the node host
/// ⭐ DB-237 — the private stake: stake, claim and unstake as ONE chain object (the `YieldClaim` class tag).
pub use usdm_ledger::stake_tx;
/// ⭐ LIQUIDATION SPEC §10 — the stability-pool deposit as a chain object.
pub use usdm_ledger::pool_tx;
/// ⛔⛔⛔ DB-124 — the ≥2/3-attested price mark: what ONE external atomic unit is worth. Without it the peg
/// counted a piconero as a USDm cent and 1 XMR could mint ~$6.67B at the 150% ratio.
pub use usdm_ledger::order_post_tx;
pub use usdm_ledger::price_mark_tx;
pub use usdm_ledger::price_history;
pub use usdm_ledger::shamir; // §BR-5: Shamir secret sharing over GF(2^8) — the cash-out ticket key, t = ceil(2n/3) of custody
pub use usdm_ledger::epoch_key; // §BR-9a: the per-epoch threshold key — dealer-free lattice DKG, one ciphertext per ticket
pub use usdm_ledger::timelock; // §BR-9b: the no-holder hash-chain timelock, prototyped and measured (spec §20)
pub use usdm_ledger::eth_tx; // AN ETHEREUM TRANSACTION, ENCODED AND SIGNED BY THE NODE (bridge endpoint)
pub use usdm_ledger::eth_vault; // THE ETHEREUM VAULT, THE NODE'S SIDE: the IonVault contract's arithmetic, mirrored byte for byte (bridge endpoint)
pub use usdm_ledger::epoch_deal_tx; // §BR-9a step (b): a custodian's epoch-key deal and the fold's epoch-key ledger
pub use usdm_ledger::epoch_release; // §BR-9a step (c): the sealed epoch release, per-dealer fraud proofs, the ticket sealed to its epoch
pub use usdm_ledger::epoch_fraud_tx; // §BR-9a step (c): Class::EpochKeyFraud — a convicted epoch-key dealer slashed at the bond step
pub use usdm_ledger::price_relay; // §21: the onion price relays — verified list, parsers, sampling, the two-network median
pub use usdm_ledger::validator_activity; // §22: activity as chain state, bench from selection, 7-day unbond, uptime pay, operator-first slash
pub use usdm_ledger::btc_filter; // §22 6: the bundled Bitcoin watcher's core — BIP 157/158 filters, PoW + retarget, three-peer agreement
pub use usdm_ledger::keep_awake; // §22 7: the OS keep-awake a validator holds with its operator's consent, while seated
pub use usdm_ledger::btc_p2p; // §22 6: the bundled Bitcoin watcher's wire — framing, BIP 157 messages, witness blocks, SOCKS5 to onion
pub use usdm_ledger::btc_neutrino; // §22 6: the bundled Bitcoin watcher — three-peer filter agreement, committed blocks, coins
pub mod xmr_daemons; // §22 6: a Monero deposit counts only when three onion daemons agree on its block
pub mod xmr_supervisor; // §22 6: the custodian's monero-wallet-rpc, run by the node against onion daemons — no local Monero node
pub use usdm_ledger::entry_mix; // §BR-6: the entry mix — WabiSabi-shaped credential CoinJoin with MonerousD notes as credentials
pub use usdm_ledger::cashout_ticket; // §BR-5: the constant-width, redeem-commit-bound cash-out ticket // §BR-4: the 7-day TWAP and the 30-day low over the certified marks (Uniswap v2/v3 oracle shape)
/// DB-240 — the price-quote lane: a bonded validator's own signed observation, the gatherer's bounded book,
/// and the ≥2/3 quorum read a publisher needs to put a `PriceMark` on chain.
pub use usdm_ledger::price_quote;
/// ⛔⛔⛔ THE SECURITY BUDGET — the retention endowment that pays for note retention, priced by a
/// CONTROLLER over observed state rather than by a forecast about storage prices. Zero issuance.
pub use usdm_ledger::economics;
pub mod node_files; // DB-341: the one state directory and served port every per-node file is named through (below the node)
pub mod persist;
/// #73 PoUW base hash seam. The PoUW hash on EVERY device is the pure-Rust Poseidon2-KoalaBear PQ
/// kernel. There is NO classical branch and no build flag that selects one: the C RandomX fallback
/// was removed at the source 2026-07-14 (`pouw`, Cargo.toml), and the `pq-randomx` feature that once
/// gated it no longer exists in `[features]`.
pub use usdm_ledger::pouw;
/// #73 PoUW engine — the balanced puzzle + non-outsourceable spend-key proof (`pi`): challenge, target,
/// per-node coinbase secrets, and the WHIR pow-bind prove/verify glue ([`whir_decider`]).
pub use usdm_ledger::pow;
/// SHARED-KERNEL PQ-PoW (the PQ-PoUW kernel) — a memory-hard PoW hash on the prover's OWN Poseidon2-KoalaBear
/// kernel (mining hardware == proving hardware). Pure Rust; the DEFAULT kernel on every device
/// (docs/POUW_SHARED_KERNEL_DESIGN.md).
pub use usdm_ledger::pow_pq_kernel;
pub use usdm_ledger::bond_tally;
pub use usdm_ledger::pqauth;
pub use usdm_ledger::pqkem;
pub use usdm_ledger::protocol;
pub use usdm_ledger::psm;
pub use usdm_ledger::reward;
pub use usdm_ledger::sat_bond_tx; // Class::SatBond: the CUSTODY bond in SAT (docs/SATOSHI-NATIVE-TOKEN.md §6, closes DB-391)
pub use usdm_ledger::quorum_math; // the two-thirds thresholds of every bonded tally: exact, Kani-proven (kani-proofs)
pub use usdm_ledger::sat_schedule; // SAT issuance schedule + custody pendulum: pure arithmetic, Kani-proven (kani-proofs)
pub use usdm_ledger::satoshi; // SATOSHI (SAT): the native token, issued only as the per-block mining reward (docs/SATOSHI-NATIVE-TOKEN.md)
pub use usdm_ledger::sat_value; // A-F226: SAT valued at what its bonded supply really sells for in the keyless launch pools
pub use usdm_ledger::miner_payout_tx; // §BR-11: Class::MinerPayout — the miner pool's constant per-block payout (spec §9, §16)
pub use usdm_ledger::prover_payout_tx; // ⭐ V8 prover market piece 3: Class::ProverPayout
pub use usdm_ledger::release_attestation_tx; // §BR-10: Class::ReleaseAttestation — builders' signed reproducible-build attestations
pub mod block_part; // ⭐ R4 — a pulled block crosses every bulk lane in parallel and is judged whole
pub use usdm_ledger::custody_vaults; // ⭐ SAFE AT SCALE — the bonded set cut into custody committees of 8 to 16 (stage V1: the function and its invariants)
pub use usdm_ledger::vault_merge_tx; // ⭐ SAFE AT SCALE — `Class::VaultMerge`: a custody vault at half strength or under hands its ledgers to another vault
pub use usdm_ledger::vault_cover_tx; // ⭐⭐ BRIDGE-COVER — `Class::VaultCover`: a vault proves its cover once a payout quarter
pub mod canon_carrier_core; // ⭐ A-F114 — the one absence carrier (the wallet and the custody cover carrier)
pub use usdm_ledger::release_confirm_tx; // ⭐ A-F114 — `Class::ReleaseConfirm`: a payout's release as a chain object
pub use usdm_ledger::reserve_cost_tx; // ⭐ SAFE AT SCALE — `Class::ReserveCost`: a vault's reserve falls by the public fee its custody paid a foreign chain to move its own coins
pub use usdm_ledger::vault_rebalance_tx; // ⭐ SAFE AT SCALE, stage three — `Class::VaultRebalance`: part of one custody vault's ledgers moves to another vault, by proof (spec §3g)
pub use usdm_ledger::vault_key_tx; // ⭐ SAFE AT SCALE, stage three — `Class::VaultKey`: a custody vault takes the key of its members, or retires a key it replaced
pub use usdm_ledger::deployment_signal_tx; // §BR-10: Class::DeploymentSignal — the validators' half of bicameral activation
pub use usdm_ledger::deployment; // §BR-10: signalled deployments — BIP9 version bits, bicameral activation (DB-392)
pub use usdm_ledger::sat_set_aside; // §BR-13: Class::SatSetAside — the developer SAT set-aside, proven ≤ 2M SAT (spec §11)
pub use usdm_ledger::bounty_payout_tx; // §BR-10 / spec §8.4: Class::BountyPayout — the bug bounty from the surplus buffer
pub use usdm_ledger::bond_yield_claim_tx; // §BR-3 17.6: Class::BondYieldClaim — a validator's own-weight bonders' yield (spec §17)
pub use usdm_ledger::sat_delegation_tx; // §BR-3 17.3/17.4: Class::SatDelegation — delegated SAT bonds as asset-tag conversion (spec §17)
/// HF44 private L2-settlement carrier (verify-if-present, state-root-chained, fail-closed seam).
pub use usdm_ledger::settlement;
pub use usdm_ledger::site;
/// MonerousD Veil, build step 1: `.mud` names, chunked site roots, a chunk's shard and its holders.
pub mod veil;
pub mod veil_lane;
/// MonerousD Veil search: every published site, read by what its own front page says, searched on this node alone.
pub mod veil_search;
/// D4 availability: the ring of applied calls' sealed storage blobs a back end's readers rebuild its state from.
pub mod contract_blobs;
pub use usdm_ledger::claim_watch;
/// HF38 confidential reserve-solvency carrier (verify-if-present, fail-closed seam).
pub use usdm_ledger::solvency;
pub use usdm_ledger::spend_frontier;
pub mod spend_lock;
pub mod sync;
/// ALWAYS-UP Tor SOCKS supervisor: the node auto-spawns + KeepAlive-supervises its own `tor` so onion
/// connectivity (gossip mesh + bridge watch) is never a flaky external dependency, and a node can run
/// onion-only on any device (incl. a phone) with nothing external to configure.
pub use usdm_ledger::tor_supervisor;
/// The UNSPENT-NOTE accumulator: spend by DELETION, so state is a function of circulating supply rather than
/// history. See the module docs for why the nullifier model cannot meet the zero-growth /goal.
pub use usdm_ledger::unbond_tx;
pub use usdm_ledger::equivocation_tx;
pub use usdm_ledger::roster_attest_tx; // Class::RosterAttest (FIN-ROSTER-CARRIED)
pub use usdm_ledger::vote_key_tx; // Class::VoteKey (CERT-SETTLE-HASHSIG RL1)
pub use usdm_ledger::finality_vote_tx; // Class::FinalityVote: a finality vote the block carries (G2 2026-10-22: finality is one function of the chain)
/// ⛔ DB-274 P4b — a reserve THEFT slash as a CHAIN OBJECT (offenders bound in the certificate, applied at the fold).
pub use usdm_ledger::theft_tx;
/// ⭐ §CW — a validator seat as a CHAIN OBJECT (free while the reserve is zero), replacing the env self-bond.
pub use usdm_ledger::membership_bond_tx;
pub use usdm_ledger::validator;
// DB-370 — slashing protection: a validator never signs a second block at a height it already voted, across restarts.
pub mod vote_guard;
pub use usdm_ledger::vdf_clock;
/// The node's ONE proof surface — pure-Rust HVZK-WHIR via the small vendored `usdm-decider` crate:
/// the whole-chain block decider (DSYNC adopt gate), the direct per-tx spend gate (Send / bond / …),
/// and the #73/#142 coinbase pow-bind. Identical on every device; the retired pqpool STARK-era FFI is
/// DELETED (never linked).
pub use usdm_ledger::whir_decider;
pub mod xmr_watch;
pub mod agg_market;
#[cfg(any(test, feature = "bridge-test-oracle"))]
pub mod btc_regtest;
pub mod eth_payout;
pub mod eth_rpc;
pub mod eth_watch;
pub mod frost_lane;
pub mod frost_sol;
pub mod frost_zec;
pub mod keeper;
pub mod legacy_v76;
#[cfg(feature = "libp2p-onion-ffi")]
pub mod onion_transport;
pub mod pad;
pub mod sealed_body;
pub mod sol;
pub mod sol_payout;
pub mod sol_watch;
#[cfg(any(test, feature = "bridge-test-oracle"))]
pub mod xmr_regtest;
pub mod zec_payout;
pub mod zec_watch;
