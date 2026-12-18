// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! MonerousD's recursive proof tree (docs/LEVEL-AGGREGATE-SPEC-20261115.md §12): throughput that rises with the nodes,
//! because a block's proof stays constant while the payments it carries grow with the producers.
//!
//! * [`isa`]  the verifier row: column map, instruction set, native executor.
//! * [`vm`]   its constraint, its proof on the chained committed door, and the program claim.

pub mod absence_u; // A-F114: the universal merge program (one claim at any depth, child constants bound)
pub mod sorted_span; // PERFECT-CHAIN B1: a span's sorted tag tree and its low-leaf absence (docs/PERFECT-CHAIN-PLAN-20261122.md §7)
pub mod epoch_imt; // SOLSTICE V1-b: the open epoch's tags as an indexed Merkle tree (Aztec's nullifier tree), insert / member in circuit
pub mod span_fold_ssa; // SOLSTICE V1-b: the span's state transition proven (first wins, the epoch tree, T/L/S, the chain)
pub mod span_build_ssa; // SOLSTICE V1-a: a span's T, L and S proven, so a node holds no tags (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md)
pub mod span_chain; // PERFECT-CHAIN B1: the chain's span form (record step, span step) and its span leaf (plan §11)
pub mod span_merge; // ⭐ SOLSTICE U1e: the span merge — one proof a span over every shard, combined values only (audit U1e)
pub mod epoch_tag; // PERFECT-CHAIN B4 (design 1′): the epoch tag a spend reveals in the nullifier's slot
pub mod epoch_chain; // PERFECT-CHAIN B4b: the carrier chain of one step an epoch (sorted epoch tags + record-leaf root) and its 32-epoch leaf
pub mod epoch_evidence; // PERFECT-CHAIN B4: evolving GGM tags and a committee's batched exclusion, measured (plan §16)
pub mod absence_ssa; // A-F114 2a: the sound absence carrier (hash-chain leaf, merge verified in circuit)
pub mod prod_perm_ssa; // A-F114 2b: the production Poseidon2 as multiply-adds (the chain's compress in circuit)
pub mod door_ssa; // the SSA row: a carrier's committed / chained door as a program
pub mod fold_claims; // the SSA row: many program claims folded into one by a sumcheck in circuit
pub mod gate_eval;
pub mod gate_ssa; // the SSA row: an inner gate emitted as multiply-adds, folded at γ
pub mod gkr; // the SSA row (spec §13): the memory argument's fractional sum by GKR
pub mod isa;
pub mod ledger_ssa; // V2 (b): the block's joined ledger proof (a light-decider batch) verified on the builder
pub mod da_ssa; // PERFECT-CHAIN B6 (b): a block's data-availability bundle verified on the builder
pub mod ssa; // the SSA row (spec §13): universal row-local gate, builder, packer, executor
pub mod ssa_inner; // a merge's child: an SSA proof verified inside an SSA program, its program claim deferred
pub mod ssa_door; // the SSA row's door: one commitment, the bus by GKR, the preprocessed program checked natively
pub mod tree_ssa; // the tree on the SSA row: leaves, merges, the root and its native check
pub mod pass_memo; // A-F213 / A-F265: one memo of verified passes (Bitcoin Core's script cache), the root's and the spend wrapper's
pub mod pad_tie; // ⭐⭐ SOLSTICE SC9-PADS-TIE: a part's body tied to its tree proof, the selector a witness only (native reference)
pub mod shard_imt; // ⭐ SOLSTICE V3 piece 1: the epoch tree by shard (a node holds its shards, follows the rest by root)
pub mod batch_bits_air; // ⭐ SOLSTICE V8-c 6b: a sampled value's canonical bits (ssa::Op::Bits) in lanes
pub mod batch_mac_air; // ⭐ SOLSTICE V8-c: Ea4 multiply-add chains (weights, Horner) in fixed-wiring lanes
pub mod batch_sumcheck_air; // ⭐ SOLSTICE V8-c: sumcheck rounds over Ea4 in fixed-wiring lanes
pub mod batch_sponge_air; // ⭐ SOLSTICE V8-c: overwrite-mode sponge chains (leaf hashes, the transcript) in fixed-wiring lanes
pub mod batch_merkle_air; // ⭐ SOLSTICE V8-c: Merkle authentication paths in fixed-wiring lanes on the uni-stark (design §9.6)
pub mod verify_prog; // piece C (lane aggc): a committed-door proof's verification as a program for the verifier row
pub mod verify_whir_ssa; // the SSA row: WhirVerifier::verify on the builder (ported from verify_whir)
pub mod verify_whir; // piece C (lane aggc): WhirVerifier::verify as a program, its layers pinned against the native verifier
pub mod vote_ssa; // ⭐ CERT-SETTLE-HASHSIG: a lock vote (usdm_decider::vote_sig) verified on the SSA builder
pub mod vm;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod air_census; // every AIR's declared degree and next-row columns against what its constraints measure (lane eco, 2026-12-06)
