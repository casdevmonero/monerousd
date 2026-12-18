// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐⭐ SH5c (docs/SOLSTICE-UPGRADE-SH5-DEEP-AUDIT-20261125.md) — THE PRE-SOLSTICE LAYOUTS, FROZEN: main's snapshot schema 76 exactly as
//! the release before Solstice 1.0 writes it (copied verbatim from main 4ab2c69a: `NodeSnapshot`, `sync::{NullifierSnapshot,
//! SyncState}`, `block::{Block, BlockHeader}` — the four nested layouts the Solstice release changed, the rest shared), so the
//! Solstice release can read a node's own state at the handoff height and migrate it once (`migrate`). Never written: only read.
#![allow(dead_code, clippy::all)]
use serde::{Deserialize, Serialize};
#[allow(unused_imports)]
use crate::block::*;
#[allow(unused_imports)]
use crate::sync::*;
#[allow(unused_imports)]
use crate::persist::*;
#[allow(unused_imports)]
use crate::hash::Hash32;
#[allow(unused_imports)]
use crate::spend_frontier::PoseidonSpendFrontier;
#[allow(unused_imports)]
use crate::peg::PegLedger;
#[allow(unused_imports)]
use std::collections::HashMap;
#[allow(unused_imports)]
use crate::persist::{fixed_u64, fixed_u128};
#[allow(unused_imports)]
use crate::sync::{letter_acc_seed, dir_acc_seed};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct BlockHeaderV76 {
    /// Consensus/version tag (hard-fork gating lives here).
    pub version: u32,
    /// DAG parents: the tips the producer observed. `>= 1` for every non-genesis block; genesis
    /// alone has none. The selected parent is chosen among these by GHOSTDAG (max blue_work).
    pub parents: Vec<BlockId>,
    /// Producer's wall-clock stamp (median-time-past bounded in consensus).
    pub timestamp: u64,
    /// PoUW grind nonce. Validity (checked in the consensus brick) = the PQ-PoUW hash over the hashing
    /// preimage (which folds in `pow_bind`) meets the target implied by `work`.
    pub nonce: u64,
    /// This block's PoUW work — the accumulated-difficulty contribution the DAG sums into
    /// blue_work. Set by the adaptive GHOSTDAG DAA at template time; consensus (brick 6) binds it
    /// to the PQ-PoUW target and the DAA window, so it is never a free/pinned value.
    pub work: u128,
    /// #73 non-outsourceable bind: `H(pi)`, where `pi` is a WHIR proof that the miner holds the
    /// coinbase reward spend key bound to this block's challenge. Folded into the PoW preimage so
    /// a valid hash *requires* the spend key — the "useful"/non-outsourceable part of PoUW.
    pub pow_bind: Hash32,
    /// Merkle root over this block's ordered PQ tx ids (its mergeset of newly-included txs).
    pub tx_merkle_root: Hash32,
    /// The confidential note-tree frontier root AFTER applying this block (#106 state commitment).
    pub frontier_root: Hash32,
    /// The O(1) nullifier-accumulator (indexed-Merkle) root this block's spends prove NON-membership
    /// (unspent) against — the spent-state commitment, at PARITY with `frontier_root` (the note side).
    /// Committed in the header id (folded into `preimage`) so the spent-state is tamper-evident and
    /// gossiped: two nodes whose tips agree on this root agree on the SPENT SET by construction, which
    /// is the split-detection substrate for the trustless double-spend gate ([[crate::nullifier_tree]]).
    /// Genesis carries `Hash32::ZERO` (no spends); its integrity rides the same carrier/recursive-proof
    /// layer that guards `frontier_root` (a wrong root fails the block's spend non-membership proofs).
    pub nullifier_root: Hash32,
    /// ⭐⭐⭐ DB-154 — THE MERKLE ROOT OF THE SPENT SET, BEFORE THIS BLOCK.
    ///
    /// `nullifier_root` above is the A_tip PROJECTION: an order-free 256-bit fold that answers "is the
    /// spent set the same" and nothing else. A wallet cannot fold a copath against a fold. So the copath
    /// lane had NOTHING in consensus to anchor to — a wallet checking a served non-membership copath was
    /// trusting the one node that served it, which is the local-state-decides-truth class wearing a proof.
    ///
    /// This is the tree root the copath actually describes, committed by the block that produced it, in
    /// the same PRE->POST shape `nullifier_root` -> `nullifier_proof.post_root` already uses.
    ///
    /// ⛔ WHY COMMITTING IT DOES NOT REPRODUCE THE 2026-08-14 STALL. That stall came from
    /// `sparse_acc.root_bytes()` — a root advanced by a LINEAR pre->post chain, which required replaying
    /// the producer's exact block ORDER (node A folded 47 blocks, node B folded 2 with 32 parked,
    /// `nf_root_agree=false` while `nf_acc_agree=TRUE`). This root is the `RefSparseNf` TREE's, whose
    /// leaves live in a sorted `BTreeSet`, so it is a function of the spent SET. MEASURED by
    /// `nf_sparse::db154_order_free_root`: 24 nullifiers, THREE insertion orders, ONE root; and a set
    /// missing one nullifier reaches a different root. Set-derived is exactly the property that makes
    /// A_tip safe to commit, so this commits on the same grounds.
    ///
    /// ZERO = this producer held no tree (a restarted or jumped node before its warm stream completes).
    /// Production and gossip are NEVER gated on it — the same law `nullifier_proof.fold` already states —
    /// so a treeless producer cannot halt the chain, and every node that DOES hold a tree still checks it.
    #[serde(default)]
    pub sparse_root: Hash32,
    /// O(1) advisory chain-accumulator digest (DOMAIN_CHAIN_ACC) folding the chain to this block.
    /// Carried so an instant-synced node references parents without their full bodies.
    pub chain_acc: [u8; 16],
    /// Confidential coinbase reward-note commitment (`crate::reward`). ZERO-ISSUANCE, and that half is
    /// real: there is no mint path for a reward anywhere in the tree, so the property holds by ABSENCE
    /// rather than by a check that could be disabled.
    ///
    /// ⛔ CORRECTED 2026-09-23 — THIS DOC USED TO SAY THE REWARD IS "a confidential spend of a
    /// fee/reserve-yield revenue note to the miner". IT IS NOT, AND NO SUCH SPEND EXISTS. Traced:
    /// `order_fill_fee_bps` reaches the circuit (`verify_order_fill`), where the taker half enforces
    /// `value_in = change + (pay_b + fee)` while the settlement's outputs are exactly three notes —
    /// maker payout, taker payout, taker change (`order_fill_tx`, "bounded by protocol constant 3 ...
    /// a settlement creates no other output"). The maker receives `pay_b`, not `pay_b + fee`, and NO
    /// output note carries `fee`. The fee is therefore BURNED — which is what `crate::liquidation`
    /// independently says it is ("the 10 bps order-fill burn ... lowers `L` with `R` untouched, so
    /// `R/L` rises with every trade"). Two docs described one value differently; the circuit settles it.
    ///
    /// So this field commits to a reward that is currently WORTH NOTHING: `crate::reward` derives an
    /// opaque per-node, block-unique digest and no value ever flows to it. The miner incentive is built
    /// in [`crate::economics`], which is the only place that may decide what funds it.
    pub miner_commitment: Hash32,
    /// ACCOUNT-INDEXED DA commitment: the O(1) running accumulator over this chain's account-bucket writes
    /// ([`crate::account_da`]). Folded into the header id, so a node cannot serve a wallet a bucket the chain
    /// never committed — which is what keeps an instant one-lookup restore SELF-VERIFYING instead of trusting
    /// whoever answered. Folds the CANONICAL `(bucket, note_cm)`, never the sealed bytes (those embed a
    /// node-local seq and would diverge between peers).
    #[serde(default)]
    pub account_root: Hash32,
    /// THE HEADER'S COMMITMENT TO THE BODY'S OUTPUT NOTES - `blake3(output_notes)`.
    ///
    /// Without it the id commits to `tx_merkle_root` (which tx IDS were selected) but NEVER to the note
    /// BYTES the block ships, so two nodes could hold the SAME block id with DIFFERENT `output_notes`: the
    /// producer assembles them from its own pool, the receiver stores whatever arrived, nothing notices.
    ///
    /// MEASURED, `two_mining_nodes_that_exchange_blocks_agree_on_every_record_ordinal`, first divergence:
    ///   addr=91990819159692608: A=(1 chunk, 1153 B, [204,85,44,197,..]) B=(1 chunk, 1153 B, [216,202,125,14,..])
    /// Same canonical address (a pure function of the block id), same length, DIFFERENT note. From there the
    /// two nodes derive different leaves, different block roots and different `spend_frontier_root`s, so a
    /// wallet's witness verifies only on the node it happened to ask.
    ///
    /// A 32-byte COMMITMENT, not the payload: fixed size however many notes the block carries, so this adds
    /// no per-block growth. A block whose notes were altered in transit is now a DIFFERENT block.
    #[serde(default)]
    pub output_notes_root: Hash32,
    /// ⭐⭐⭐ DB-165 — THE HEADER'S COMMITMENT TO [`BlockV76::note_commitments`].
    ///
    /// ⛔ AND IT IS NEVER THE EMPTY HASH, WHICH IS THE POINT. `output_notes_root == Hash32::hash(&[])` is
    /// how SIX call sites ask *"was this block IDLE?"* — a quiet/busy oracle sitting in the header, read
    /// by the fold, the shell door and the record path. The carrier is never empty, so this root cannot
    /// answer that question at all, and the sites that leaned on the sentinel must state their predicate
    /// some other way.
    #[serde(default)]
    pub note_commitments_root: Hash32,
    /// ⭐⭐⭐ THE HEADER'S COMMITMENT TO THE BODY'S NULLIFIER TAG SET — the spend-side twin of
    /// [`Self::output_notes_root`], and for the identical reason.
    ///
    /// `nullifier_root` commits the PRE-block accumulator, but nothing in the id committed to the TAGS the
    /// block ships (`NfBlockProof::padded_tags`) — and those tags are what every node folds into A_tip and
    /// records to its DA-nf shard. A relay could therefore strip or swap a block's tag set and re-prove the
    /// carried height-1 fold (it is publicly re-provable in ~0 ms), leaving two nodes holding the SAME block
    /// id while folding DIFFERENT spend sets. Before the accept-time fold that made the block park forever
    /// on honest nodes (a silent liveness attack); with the fold now unconditional it would instead diverge
    /// their accumulators, so the binding must close it at the id.
    ///
    /// `blake3(tag0 ‖ tag1 ‖ …)` over the block's tags in order — a 32-byte COMMITMENT, never the payload,
    /// so it is the same size whatever the block's spend count and adds no per-block growth. A block whose
    /// tag set was altered in transit is now a DIFFERENT block, and fails `validate_structural` outright.
    #[serde(default)]
    pub nullifier_tags_root: Hash32,
    /// ⭐⭐⭐ P4′a — THE HEADER'S COMMITMENT TO THE BODY'S LOCATOR TAGS ([`BlockV76::oli_tags`]).
    ///
    /// The FINDABILITY twin of [`Self::output_notes_root`]. A note's ciphertext being on chain is only half
    /// of "the money is there": without its locator tag the note is in NO index, so its owner cannot find it
    /// from their seed and cannot spend it. Measured that exact way on 2026-08-10 — node A indexed 4 tags,
    /// node B ingested the same blocks and indexed 2, and send 2's notes sat on chain invisible to their
    /// owner. Carrying the tags on the block fixed the ingest race; this closes the other half, because a
    /// carried-but-unbound sidecar can be STRIPPED in flight (or by a backfill peer) with the block id
    /// unchanged — which is silent fund loss, not a detectable attack.
    ///
    /// This is what makes the P4′b re-derivation SOUND: a restarted node rebuilds its locator index from
    /// tags it fetched from an arbitrary peer, and it can only trust them because the id binds them.
    ///
    /// `blake3(oli_tags)` — a 32-byte COMMITMENT, never the payload, so it is the same size whatever the
    /// block's real-note count and adds no per-block growth.
    #[serde(default)]
    pub oli_tags_root: Hash32,
    /// ⭐⭐⭐ P4′a — THE HEADER'S COMMITMENT TO THE BODY'S ACCOUNT-DA TARGETS ([`BlockV76::account_targets`]).
    ///
    /// Same reasoning as [`Self::oli_tags_root`], for the other findability sidecar: the targets are what
    /// file a note into its owner's account bucket on EVERY node, and `account_root` commits the resulting
    /// accumulator but never the target BYTES that produced it. A relay that strips them leaves a peer
    /// filing nothing while holding the same block id — the measured "recipient's node serves an empty
    /// bucket" failure.
    ///
    /// `blake3(account_targets)` — 32 bytes, constant whatever the block carries.
    #[serde(default)]
    pub account_targets_root: Hash32,
    // (the unspent-tree deletion set and its header commitment were retired on 2026-09-22 — spends are
    //  refused by the nullifier accumulators; see docs/UNSPENT-SET-UNLINKABILITY-DESIGN.md)
    /// ⭐⭐⭐ THE HEADER'S COMMITMENT TO THE BODY'S VALIDATOR-BOND SET ([`BlockV76::bond_set`]).
    ///
    /// The FINALITY twin of [`Self::del_set_root`], closing the same "a block must carry what applies
    /// it" gap for the bonded-validator set. Bond admission used to run ONLY in the producer's produce
    /// path, from its own mempool's tx bodies — so the ONE node that produced the bond block held
    /// `validators=1` and voted, while every ingesting peer, every DSYNC joiner and every restarted
    /// node derived `validators=0`, rejected those votes at the `bond_of(voter)==0` gate, and reported
    /// `finalized_height=0` forever. MEASURED 2026-08-22 on the live pair: origin
    /// `{"validators":1}` + finality advancing 2148→2192, joiner `{"validators":0}` +
    /// `finalized_height:0` across every sample while ingesting the same blocks.
    ///
    /// `blake3(bond_set)` — a 32-byte COMMITMENT, never the payload, so a stripped or swapped bond
    /// set is a DIFFERENT block (`validate_structural` refuses it), never a quietly divergent one.
    #[serde(default)]
    pub bond_set_root: Hash32,
    /// ⭐⭐⭐ THE HEADER'S COMMITMENT TO THE BODY'S DIRECTORY SET ([`BlockV76::dir_set`]) — the on-chain
    /// @username + Letter-group registrations this block applies. The DISCOVERY twin of `bond_set_root`:
    /// a directory (usernames, group listings) is CONSENSUS-ORDERED state that every node must reconstruct
    /// identically by FOLDING the chain — NOT a per-node disk cache (which was a pre-DA artifact that made
    /// local disk a mini-authority, violating DA-is-the-ledger + no-local-storage). Each carried entry is
    /// ML-DSA-authenticated and re-verified at apply, so first-come/owner-continuity is decided by canonical
    /// chain order, not a gossip race. `blake3(dir_set)` — a 32-byte COMMITMENT, never the payload, so a
    /// stripped or swapped registration is a DIFFERENT block (`validate_structural` refuses it).
    #[serde(default)]
    pub dir_set_root: Hash32,
    /// ⭐⭐⭐ THE HEADER'S COMMITMENT TO THE BODY'S LETTER SET ([`BlockV76::letter_set`]) — the on-chain anchor
    /// of the Letter messenger's DA content stream. The block carries only 32-byte COMMITMENTS (constant
    /// cover-padded shape, [`crate::letter::LETTER_CMS_PER_BLOCK`]); the sealed blobs ride the record layer's
    /// letter lane and every fetched blob is VERIFIED against these committed values (a forged or swapped
    /// backfill blob is refused fail-closed). `blake3(letter_set)` — 32 bytes, constant whatever the real
    /// mail volume, so a stripped or swapped set is a DIFFERENT block.
    #[serde(default)]
    pub letter_set_root: Hash32,
    /// ⭐ PRIVATE SHARDING §2.2 — the header's commitment to [`BlockV76::tag_evidence`], so a relay that strips or replaces a block's
    /// evidence makes a different block. A 32-byte commitment, the same size whatever the evidence holds.
    #[serde(default = "crate::block::empty_tag_evidence_root")]
    pub tag_evidence_root: Hash32,
    /// ⭐ JOINING BY WORK (`crate::join_proof`): the root of this block's level array, checked at graft like any other header rule.
    pub level_root: Hash32,
    /// The producer's newest fold position and commit. Never a reason to refuse a block: a wrong one only fails to vouch.
    pub fold_ordinal: u64,
    pub fold_commit: Hash32,
    /// The producer's newest band position and commit. Separate, because a node's band legally lags its fold.
    pub band_ordinal: u64,
    pub band_commit: Hash32,
    /// ⭐⭐⭐ §BA — THE HEADER'S COMMITMENT TO THE BODY'S CREDIT SET ([`BlockV76::credit_set`]).
    ///
    /// The JUSTIFICATION sidecar. Every other root above commits to something the block MOVES; this one
    /// commits to the evidence that the block was ALLOWED to move it. A note that no spend published and
    /// no transaction this node resolved can justify used to be received on the producer's word — §BA,
    /// measured as `peer RECORDED it=true · peer holds it UNSPENT=true` for a commitment the producer
    /// simply invented. The credit set carries the framed CHAIN OBJECT that authorises each such note, so
    /// a peer holding no transaction body can still check it: `chain_object::admissible` on the object's
    /// own bytes, then `carried_note_payloads` must name the commitment.
    ///
    /// It binds UNCONDITIONALLY like every root above it, and for the sharper reason: an unbound
    /// justification sidecar is not a sidecar at all — a relay would simply append the object that excuses
    /// whatever note it wanted to plant. `da_sidecar_root_of` over the carried bytes, 32 B per header
    /// whatever the block carries, so it takes no term in height, notes or spends.
    #[serde(default)]
    pub credit_set_root: Hash32,
    /// ⭐⭐⭐ DB-223 — THE HEADER'S COMMITMENT TO THE BODY'S CARRIED TRANSITIONS ([`BlockV76::note_transition`],
    /// [`BlockV76::cover_transition`], [`BlockV76::member_transition`]), [`transitions_root_of`].
    ///
    /// They are the ONLY evidence a peer that holds no transaction body has for a block's spend outputs (§BA) and,
    /// from DB-223, for its spends' inputs. Unbound, a relay could STRIP a genuine one and the copy would keep the
    /// block's id: a peer grafting the stripped copy refuses the outputs a peer with the full copy records, and the
    /// real copy can never repair it (a duplicate id). Bound, a stripped or replaced transition is a DIFFERENT body
    /// under this header and the gossip door refuses it (`consensus::body_commitments_admit`). UNCONDITIONAL like
    /// every root above: an absent transition commits a fixed marker, never a skip. 32 B per header, constant.
    #[serde(default)]
    pub transitions_root: Hash32,
    /// §RF-3 (padding spec v2 §2.4, C2) — THE COMMITMENT TO THE PRODUCER'S HEADER SEED: `P(HEADER_SEED_DOMAIN ‖ seed)`
    /// (`usdm_decider::slot_ledger::seed_commit_native`), its 8 canonical lanes as u32 LE. The seed itself is the
    /// producer's private randomness — never carried, never derivable — and drives every cover tag and cover note
    /// commitment of the block's slot ledger; this word is the ONE public cell the ledger aggregate binds on every row,
    /// so the door rebuilds the statement from the header alone. Bound into the id, so a swapped commit is a DIFFERENT
    /// block. Every block that does not carry a ledger commits `Hash32::ZERO` (no seed has that commit).
    /// cons: 32 B per header, constant; headers are not retained, so zero permanent state.
    #[serde(default)]
    pub cover_seed_commit: Hash32,
    /// §RF-3 — THE ANCHOR OF THE BLOCK'S MEMBER LEDGER (Zcash Sapling shape: a spend names an anchor, a prior tree
    /// root, and the node checks it against its root HISTORY): `member_ring::ring_digest_of` of the anchor ring the
    /// producer proved its member ledger under. The ring digest is a PUBLIC INPUT of that proof and producers sit at
    /// different fold positions at DAG width > 1, so a peer can never verify under its OWN ring; it verifies under this
    /// word and the fold refuses a word absent from the canonical ring-digest history. Bound into the id, so a swapped
    /// anchor is a DIFFERENT block. Every block that carries no member ledger commits `Hash32::ZERO`.
    /// cons: 32 B per header, constant; headers are not retained, so zero permanent state.
    #[serde(default)]
    pub member_ring_commit: Hash32,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct BlockV76 {
    pub header: BlockHeaderV76,
    pub tx_ids: Vec<Hash32>,
    /// #73 non-outsourceable PoUW proof `pi` (witness, NOT in the id): the #142 hashless WHIR light-decider
    /// carrier (~45KB, retiring the old 4 MiB STARK) proving the miner holds the coinbase spend key opening
    /// `header.miner_commitment` (retired 2026-09-18: pinned to ZERO, the coinbase bind is gone). The
    /// header commits to it via `pow_bind = H(pi)`, so it cannot be swapped; consensus recomputes the
    /// challenge, verifies `pi`, and checks the PQ-PoUW target ([`crate::pow::verify_block_pow`]). Empty on
    /// genesis (no miner) and on a #29 DSYNC anchor (the tip is certified by the decider proof, not re-mined).
    #[serde(default)]
    pub pow_proof: Vec<u8>,
    /// ⭐⭐⭐ §BA/§BB — THE BLOCK'S NOTE TRANSITION (witness, NOT in the id — like `pow_proof`): ONE bound
    /// aggregate plus the tuple list it stands over, so a peer holding NONE of this block's transaction
    /// bodies can still tell a real output note from one the producer invented. A peer recomputes
    /// `rows_digest` from the list, verifies once, and then admits an output note only if a VERIFIED
    /// spend published its commitment — the ALLOW-list `graft_admitted_notes` could never have.
    ///
    /// ⛔ THIS SLOT USED TO HOLD `settlement: Option<Vec<u8>>`, and that field is GONE rather than kept
    /// beside this one. It carried task #144's aggregate, which verified over ZERO ROWS with no inner
    /// carrier — anyone could produce one for any tx set (§BD, closed in §BZ) — and the entire point of
    /// the slot ("verify this ONE proof and settle the WHOLE block") is to be GRANTED on. Two fields,
    /// one sound and one forgeable, is how a caller grants on the wrong one.
    ///
    /// `None` is always legal and never blocks production or acceptance (liveness): a block with no
    /// spends has no transition to certify, and a peer then admits no notes from it rather than
    /// admitting them on the producer's word.
    #[serde(default)]
    pub note_transition: Option<NoteTransitionV76>,
    /// ⭐⭐⭐ THE CONSTANT-WIDTH HALF OF THE SAME JUSTIFICATION (DB-83). `note_transition` states
    /// single-input spends; this states every carried tag of every constant-width transaction, with the
    /// real-input count hidden by a witness selector. A block may carry either, both, or neither, and a
    /// peer judges each on its own — `verify_cover` yields the tags it ADMITS and nothing else.
    #[serde(default)]
    pub cover_transition: Option<crate::note_transition::CoverTransition>,
    /// ⭐⭐⭐ DB-223 — THE MEMBERSHIP TRANSITION ([`crate::member_transition`]): one aggregate over the block's spend
    /// inputs' member-path carriers (each proved by its WALLET over its own depth-64 path), plus the tuple list it
    /// stands over. It is the block path's evidence that every spend's input EXISTS under an anchor the door checks
    /// against its own ring — naming no record. Bound into the id by `BlockHeaderV76::transitions_root` with the two
    /// transitions above. `None` is legal (a block with no spends carries none).
    #[serde(default)]
    pub member_transition: Option<crate::member_transition::MemberTransition>,
    /// TRUSTLESS O(1) nullifier carry (witness data, NOT in the id — like `pow_proof`/`settlement`): the Gap-3
    /// recursive block proof certifying this block's WHOLE nullifier transition `header.nullifier_root` (pre) →
    /// [`NfBlockProof::post_root`] over its real spends PLUS the secret-seeded COVER decoys, padded to exactly
    /// [`crate::cover::BLOCK_FIXED_NULLIFIER_COUNT`]. Carrying the ½-MB copath witness set per block would blow the
    /// ≤1.8MB FAST pillar + the gossip budget (a per-block growth axis); this ~KB WHIR carrier instead lets a
    /// treeless VERIFIER check the transition in O(1) (`usdm_decider::nullifier_insert_air::
    /// verify_nullifier_block_carrier_bytes`) — no set stored, no copath replay, no trusted party (a forged
    /// carrier / tampered post-root fails-closed). The block's cover-count is constant, so the transition (and its
    /// carrier size) is identical every block regardless of real spend volume (digital-cash volume privacy).
    /// Empty carrier ONLY on genesis / cover-only / #29 DSYNC anchors ([[feedback_always_trustless]]
    /// [[feedback_no_growth_any_axis]] [[project_trustless_nullifier_o1_design]]).
    #[serde(default)]
    pub nullifier_proof: NfBlockProof,
    /// ⭐ THE BLOCK'S REAL OUTPUT NOTES (witness, NOT in the id — like `pow_proof`): the concatenated 1153-byte
    /// confidential note payloads this block settles. They RIDE THE BLOCK because a note is REPLICATED DATA that
    /// every node must record, and a node cannot reconstruct them from its own mempool: a peer that never
    /// admitted the tx (its spend gate verifies against ITS OWN accumulator state, so a gossiped tx can be
    /// refused there while being perfectly valid) holds no tx body, and so recorded NOTHING for a block that
    /// carried a real payment. That is precisely how a cross-device send was lost: the sender's node recorded
    /// both notes, the RECIPIENT'S node recorded zero, and the recipient's wallet — which talks only to its own
    /// node — could never see the money. Carrying them makes every grafting node record the SAME notes
    /// regardless of what its local pool happened to accept. A producer that omits or pads them can only harm
    /// its own block's recipients; the notes are opaque ciphertexts, so a forged one is simply unopenable and
    /// unspendable by anyone.
    ///
    /// ⛔⛔⛔ DB-165 — THIS FIELD NO LONGER TRAVELS. `#[serde(skip)]` keeps it in memory, where 300+ call
    /// sites read it, and takes it off the WIRE, where its LENGTH stated the block's real note count
    /// (MEASURED 2026-09-24: 0 B on a quiet block, 5,765 B on a busy one = exactly five notes).
    ///
    /// It was always a DUPLICATE: the producer builds it as
    /// `block_spendable_note_blobs(&tmpl.tx_ids)`, so it is a pure function of the block's own `tx_ids`
    /// plus the txs those ids name. Carrying it on the wire broke "one consensus object has ONE
    /// encoding" AND handed every node the input to `block_cover_secret(real_notes, seq)`, which is what
    /// let any node regenerate the DA record's 251 cover slots and name the real ones.
    ///
    /// A receiver REHYDRATES it from `tx_ids` and checks each derived note against
    /// [`BlockV76::note_commitments`] — so §BA still holds ("a grafted block's notes must be justified by
    /// the block itself, never by local state"): the COMMITMENT is the justification, and a peer cannot
    /// record a different note than the one the block committed. A peer missing a tx now DETECTS exactly
    /// which slot it lacks instead of silently recording whatever it had.
    #[serde(skip)]
    pub output_notes: Vec<u8>,
    /// ⭐ §20.2 — THE RECORD'S COVER KEY beside the body it keys (`cover::CoverKey`): drawn fresh by the producer, it travels
    /// exactly as `output_notes` does — in process with a held body, NEVER on the wire (a peer receives it with the reals on
    /// the record lane, the sidecar page or a checkpoint row). `None` with a held body is a body no door can bind.
    #[serde(skip)]
    pub cover_key: Option<crate::cover::CoverKey>,
    /// ⭐ §22b — THE WIDE OBJECTS beside the body (Bitcoin BIP152's shape: the block names what it applies, the bytes
    /// travel beside it). A chain object whose carriage is wider than [`CREDIT_INLINE_MAX`] rides the sealed credit set
    /// as a 40-byte reference (`wide_ref_of`: its carriage's hash, bound into the id through the sealed root); its bytes
    /// are held HERE, in process with the body, and travel node-to-node in the gossip envelope beside the cover key —
    /// never in the hashed block (which stays one constant shape) and never on a wallet route. A reader resolves every
    /// reference against these bytes by hash ([`credit_set_iter`]); an unresolved reference is UNREADABLE, never empty.
    #[serde(skip)]
    pub wide_objects: Vec<Vec<u8>>,
    /// ⭐ §22c (audit F14, 2026-11-10) — THE BLOCK'S SPENDS beside the body: the encoded transaction (`postcard(PqTx)`) of
    /// every ordinary send this block states, in `tx_ids` order (Bitcoin: a block is its header AND its transactions;
    /// BIP152's shape for the wire: the hashed block names them by id, the bytes travel beside it).
    ///
    /// WHY, MEASURED: the block's aggregate lays each spend's carrier from its BYTES and never checks the carrier's own
    /// opening proof, so a block stating a spend no wallet proved verified
    /// (`usdm-decider` `producer_forgery_tests::a_block_cannot_state_a_spend_whose_carrier_nobody_proved`). Checking every
    /// opening inside the block proof is about 180 times today's block proof, so the rule is the one every other class of
    /// this chain already obeys (a framed object is judged natively at the block door, `chain_object::admissible`): every
    /// node verifies every transaction a block states, itself. A node cannot do that for bytes it does not hold, so the
    /// bytes ride the block: in process with the body, node-to-node in the gossip envelope ([`gossip_encode`]) beside the
    /// cover key, NEVER in the hashed block (one constant shape) and never on a wallet route.
    /// cons: about 0.5 MB per stated spend per block hop until peers skip bodies they already hold (compact relay); kept
    /// with the body for the block window, dropped with its proofs.
    #[serde(skip)]
    pub tx_bodies: Vec<Vec<u8>>,
    /// ⭐ THE LEVEL AGGREGATE (lane agg, docs/LEVEL-AGGREGATE-SPEC-20261115.md §12–§13) — the block's ROOT, beside its
    /// bodies: a body in TREE form carries no carrier, and this one proof (`crate::agg_root::verify_root`) proves every
    /// tree-form body's statement at once, in carried order. Exactly one entry when the block carries a tree-form body,
    /// none otherwise (`spend_evidence::block_spends_are_evidenced`). Witness, NOT in the id (as `pow_proof`): the
    /// statements it proves are the bodies' own fields, which `tx_bodies_commit` binds, and `carried_commit` binds the
    /// root beside them. Rides only where the bodies ride (the peer tail, [`gossip_encode`]), so a tree-form payment's
    /// count is seen by exactly whom a full body's is today. cons: one ≈ 338 KB root a block that aggregates, on the
    /// envelope; none on the hashed block.
    #[serde(skip)]
    pub agg_tables: Vec<Vec<u8>>,
    /// ⭐⭐⭐ DB-165 — THE CONSTANT-WIDTH NOTE CARRIER. Exactly
    /// [`crate::cover::BLOCK_NOTE_COMMITMENTS_BYTES`] (256 x 32 = 8,192) on EVERY block, quiet or busy.
    ///
    /// ⛔ THIS EXISTS BECAUSE `output_notes` STATES THE BLOCK'S REAL NOTE COUNT BY ITS LENGTH. Measured
    /// 2026-09-24 (`harness::privacy`, real blocks): `output_notes` is 0 B on a quiet block and 5,765 B
    /// on a busy one — 5,765 / 1,153 = EXACTLY five notes, read straight off the wire. Worse, the DA
    /// record's 256-wide cover is derived from `block_cover_secret(real_notes, seq)` whose ONLY secret
    /// input is those same reals, so every node that receives the block recomputes the secret and
    /// regenerates all 251 cover slots. The record's padding is sound in isolation and DEFEATED BY THE
    /// BLOCK. And for an empty block the reals are empty, so that secret degenerates to a PUBLIC
    /// `hash(prefix ‖ seq)` — a one-bit quiet/busy oracle per record.
    ///
    /// ⭐ THE LAW: **anything a node can REGENERATE, an observer can DISTINGUISH.** Cover must be STORED,
    /// never derived — and storing is affordable only at 32 B a slot (8 KB) rather than 1,153 B of
    /// ML-KEM-768 ciphertext (295 KB, ten times the Tor budget). So the BLOCK carries commitments and the
    /// ciphertexts live in the DA record, fetched only by their owner through the oblivious account
    /// bucket — measured at 1 DA read, flat from 1 record to 4,000.
    ///
    /// ⛔ NOT the Bitcoin or Zcash shape and never to be cited as one: Zcash carries `encCiphertext` IN
    /// the block and hides no output count; Bitcoin carries full transactions (BIP-152 short IDs are
    /// RELAY); Monero hides no output count either. No major chain hides per-block real output count.
    /// See `docs/DB165-CONSTANT-WIDTH-NOTE-CARRIAGE.md`.
    #[serde(default)]
    pub note_commitments: Vec<u8>,
    /// ACCOUNT-INDEXED DA targets carried WITH the block: `note_cm(32) ‖ bucket(32) ‖ ek_len(2) ‖ ek` per
    /// output note.
    ///
    /// These reach the producing node on the tx submit, but a VERIFYING node only ever sees the block — so
    /// without carrying them, every peer folds a different account accumulator and files none of the notes,
    /// and a wallet on any node but the sender's gets an empty bucket. Measured exactly that way: the
    /// producer committed a live root while its peer still committed zero. Same lesson as the locator tags —
    /// anything the account map depends on must ride the block, never a submit-time side channel.
    /// ⭐⭐⭐ THE LOCATOR TAGS FOR THIS BLOCK'S OWN NOTES — CARRIED, SO INGEST CANNOT LOSE THEM.
    ///
    /// The third and last carrier in this family, after `account_targets` here and `PqTx::note_clues`. Each
    /// closed the same hole one layer further out: a node-LOCAL map deciding whether a payment is findable.
    ///
    /// Tags reach a node as a clue (gossip or with the tx) and land in `pending_tags`, which the record loop
    /// drains with `remove(&cm)`. Carrying them on the TX fixed the node that receives the tx — but a node
    /// that receives the BLOCK FIRST still has nothing to drain, and block gossip routinely beats tx gossip.
    ///
    /// MEASURED 2026-08-10, both nodes, one run: node A produced both real-note blocks and indexed 4 tags
    /// (2 notes x 2 sends); node B ingested those same blocks — it logged the 3459-byte payload 114 times —
    /// and indexed only 2. Send 2's notes were on chain and in NO index on the recipient's node, so its owner
    /// could not find them. Send 1 settled, send 2 did not.
    ///
    /// A block must carry what applies it. With the tags riding here, a verifying node indexes exactly what
    /// the producer indexed, from the block alone, with nothing to order and no message it must already have
    /// received.
    ///
    /// Wire shape `cm || k`, repeated — 32 + `oli::K_BYTES` per REAL note only. Cover slots carry no tag, so
    /// this is bounded by the real notes in one block and adds no term in height, blocks or chain size.
    /// DIGITAL-CASH-PRIVACY-REVIEWED: `k` is `index_key(clue)` — the same value already gossiped in the clue
    /// channel and already written to the DA shard by every node that indexes it. Cover shape, note count and
    /// block width are untouched, and a tag distinguishes no real note from a decoy to anyone without the
    /// locator secret.
    #[serde(default)]
    pub oli_tags: Vec<u8>,
    pub account_targets: Vec<u8>,
    /// ⭐⭐⭐ THE BLOCK'S UNSPENT-TREE DELETION SET — CARRIED, SO INGEST CAN APPLY ITS SPENDS.
    ///
    /// The fourth carrier in the family above, closing the last "a block must carry what applies it"
    /// gap: receives fold at ingest from the carried notes, but deletions derived ONLY from tx bodies
    /// (`PqTx::unspent_spends`) — bodies an ingesting peer does not hold under the constant-256 cover
    /// shape. Its unspent root could then only diverge from the producer's, and the by-record heal
    /// round-trip loses the 500ms race by construction (see [`BlockHeaderV76::del_set_root`] for the
    /// measured live failure).
    ///
    /// Wire shape: the block's CANDIDATE deleted note commitments, 32 bytes each, concatenated in the
    /// block's canonical tx order. Every READY node folds the same list through the same
    /// map-authoritative refusal rules (a commitment absent from the tree refuses identically
    /// everywhere), so producer and ingester reach the same root from the same block.
    ///
    /// cons: none — f(fixed constants), never f(history). The arithmetic: worst case
    /// `cover::BLOCK_FIXED_TX_COUNT` (256) x 32 B = 8,192 B of ONE block's payload IN FLIGHT (0.1% of
    /// the 8 MB body budget; the typical 0-2 real spends = 0-64 B), consumed at graft exactly like the
    /// carried notes above, RETAINED NOWHERE (0 B at rest — the DA record's del sidecar, which
    /// already holds applied deletions on every node, is unchanged). What it REMOVES is the measured
    /// per-block growth loop: the spend-fold heal set grew +1 per ingested block forever (78→99 and
    /// 87→110 in one live probe stretch) and re-asked ~110 record ids EVERY tick.
    ///
    /// Privacy: each value here is ALREADY block-public — the same bytes every node's DA record serves
    /// in its del sidecar to any asker, and the same deletion every public unspent-tree replay
    /// consumes. Carrying it with the block moves WHEN it arrives, not WHO can see it; amounts,
    /// owners, keys and linkage stay inside the note ciphertexts and proofs. Its length equals the
    /// block's real spend-candidate count — the SAME figure `NfBlockProof::padded_tags` already
    /// exposes on every block today (see its stale-name note); the in-circuit volume-hiding redesign
    /// covers both fields under the same acceptance gate.
    /// ⭐⭐⭐ THE BLOCK'S VALIDATOR-BOND SET — CARRIED, SO EVERY NODE ADMITS THE SAME VALIDATORS.
    ///
    /// The fifth carrier in the family above. Bond admission derived ONLY from tx bodies in the
    /// PRODUCER'S mempool (`bond_notes` + the diverted output0), so the producing node admitted the
    /// validator and every other node stayed at `validators=0`, rejected its finality votes at the
    /// `bond_of(voter)==0` gate, and could neither finalize nor return the bonded note on unbond
    /// (see [`BlockHeaderV76::bond_set_root`] for the measured live failure).
    ///
    /// Wire shape per bonding tx, canonical tx order: validator_id 32 B, then bond_amount as u64 LE
    /// 8 B, then the locked output0 note blob of [`BOND_LOCKED_NOTE_BYTES`] — [`BOND_SET_ENTRY_BYTES`]
    /// per entry. The locked note rides so ANY node can return it on an authenticated unbond — the
    /// produce path diverts output0 out of `output_notes`, so the block is the only replicated place
    /// the locked note can live (trustless liveness: no single node's stash is required to unbond).
    ///
    /// cons: none — f(bonding txs in ONE block), never f(history). A bond is a rare governance-scale
    /// action; each entry is 1,193 B of that one block's payload IN FLIGHT, consumed at graft into
    /// `validators`/`bond_locked` (state bounded by the CURRENT validator set, not by chain length),
    /// 0 B at rest on the wire path. What it removes is a liveness hole: finality only ever worked on
    /// the one node that produced the bond block.
    ///
    /// Privacy: `validator_id` and `bond_amount` are ALREADY consensus-public by design — the bonded
    /// weight is the PUBLIC stake that votes are weighed by and `/get_validator_bond` serves per-id;
    /// the locked note is the same sealed ciphertext every note on the wire is. Amounts, owners, keys
    /// and linkage of ORDINARY payments are untouched — a bond is a validator's public act.
    ///
    /// O1-FOOTPRINT-REVIEWED: bounded by protocol constant `cover::BLOCK_FIXED_TX_COUNT` — a bond rides a
    /// transaction, so a block carries at most one per tx slot. A BLOCK-lifetime field: the node folds the
    /// set into validator weight and keeps no block bodies, so it takes no term in height or bond count.
    #[serde(default)]
    pub bond_set: Vec<u8>,
    /// ⭐⭐⭐ §BA — THE BLOCK'S CREDIT SET: THE EVIDENCE FOR EVERY NOTE NO SPEND PUBLISHED.
    ///
    /// ⛔⛔⛔ WHAT IT CLOSES. A note reaches a peer three ways. A SPEND's outputs are justified by the
    /// block's [`Self::note_transition`] — one bound aggregate over carriers that verified in circuit,
    /// checkable holding no transaction body. A note of a transaction the peer happens to have POOLED is
    /// justified by that transaction's own carrier gate. Everything else — a bridge credit, an asset or
    /// wrapped mint, a bond return, a swap fill — was staged by the node that applied the object
    /// (`Node::stage_credit_note`) and rode the next produced block with NOTHING on the wire saying why.
    /// Under the constant-256 cover a peer resolves almost none of a block's bodies, so "nothing to judge
    /// from" meant RECEIVED: §BA, measured as `peer RECORDED it=true, peer holds it UNSPENT=true` for a
    /// commitment a producer invented out of nothing.
    ///
    /// ⭐ WHAT IT IS. A length-prefixed list of FRAMED CHAIN OBJECTS — the identical bytes
    /// [`crate::chain_object`] already gates — one per staged credit, carried BY THE BLOCK so a peer needs
    /// no mempool. The peer runs the same two questions the submitting node ran: `chain_object::admissible`
    /// on the object's own bytes, and then `carried_note_payloads` must NAME the commitment. An object that
    /// fails either justifies nothing, so the note it was attached to is refused like any other plant.
    ///
    /// ⛔ AND IT IS NOT A SECOND AUTHORITY. The object is the SAME one that rode `tx_ids`; this is a second
    /// CARRIAGE of evidence the chain already required, exactly as `del_set` re-carries deletions whose
    /// transactions the peer will never see. Carrying it is what makes the peer's check local instead of a
    /// fetch, which is the whole validium bargain.
    ///
    /// Wire: `u32 len then bytes` per object, in the producer's staging order.
    /// Privacy: these are consensus-public objects whose own designs already publish what they publish (a
    /// bridge deposit id, an asset id, a validator's public bond). No ordinary payment's amount, owner, key
    /// or linkage appears — a payment's notes ride the SPEND path and are justified by the transition.
    /// ⛔ ITS LENGTH TRACKS FRAMED-OBJECT ACTIVITY, and that is filed open in `harness::privacy` on its own
    /// line (DB-224): the notes are off the block wire (every payload is a 64-byte reference here), but the
    /// objects are not and cannot be while every verifier must read them to apply them — the count is the
    /// same one tx gossip already delivers whole. Hiding it from a verifier needs the objects verified
    /// in-circuit over commitments (open design); padding a set of proofs to a constant is unaffordable.
    ///
    /// O1-FOOTPRINT-REVIEWED: bounded by protocol constant `cover::BLOCK_FIXED_TX_COUNT` — at most one
    /// object per tx slot the block has, enforced at production (`credit_set_encode`) and at acceptance
    /// (`credit_set_iter` refuses a longer list). A BLOCK-lifetime field like every sidecar beside it: the
    /// node keeps an O(1) frontier and never retains block bodies, so it takes no term in height.
    /// ⛔⛔⛔ DB-224 — IT TRAVELS AGAIN, IN CARRIAGE FORM ONLY, AND THAT FORM IS A CONSENSUS RULE.
    ///
    /// DB-165 made this `#[serde(skip)]` (its length stated credit activity, and the objects carried full
    /// note ciphertexts — the only secret input of `cover::block_cover_secret`) on the premise that it is
    /// "pool-derived exactly as `output_notes` is". That premise was false: a peer rebuilt it from ITS OWN
    /// mempool, installed nothing on a miss, and grafted the block anyway — so every framed object (price
    /// mark, peg-in, wrapped mint, asset objects, fills, unbonds…) applied only where its tx happened to
    /// be pooled in time. MEASURED (DB-220 pin): the producer held the price mark, the peer held `None`.
    ///
    /// ⭐ NOW every entry is [`crate::chain_object::carriage_of`] of the object: the same class under the
    /// same codec, every note payload replaced by its 64-byte reference `cm ‖ Hash32::hash(payload)`.
    /// Every class rule reads `cm` only, so a peer judges and applies the object from the block alone;
    /// the payloads never ride the block (they reach a node as every note does — its pool or the DA
    /// record), and `validate_structural` REFUSES a block whose set holds anything but carriages
    /// (`CreditSetNotCarriage`) or names a note its own carrier does not commit (`CreditObjectWithoutSubject`).
    /// `credit_set_root` binds these bytes; the header layout is unchanged, so the genesis id is too.
    pub credit_set: Vec<u8>,
    /// ⭐⭐⭐ THE BLOCK'S DIRECTORY SET — CARRIED, SO EVERY NODE RECONSTRUCTS THE SAME @username +
    /// group directory by folding the chain (no per-node disk cache, no gossip-order divergence).
    ///
    /// The sixth carrier in the family above. A directory registration used to be adopted locally +
    /// gossiped + written to a per-node JSON file — a pre-DA design that made local disk a mini-authority
    /// and left first-come to a gossip race. Now every registration RIDES A BLOCK: the producer seals its
    /// pending registrations here, `dir_set_root` binds them to the id, and `apply_dir_set` re-verifies each
    /// ML-DSA signature + the first-come/owner-continuity rule on EVERY node — so the resolved directory is
    /// a deterministic fold of canonical chain order, reconstructed on restart/DSYNC-join from the mesh, with
    /// nothing trusted on disk.
    ///
    /// Wire shape: repeated `len(u32 LE) ‖ entry`, each `entry` a postcard-encoded
    /// [`crate::directory::DirEntry`] (kind + key + address/name/topic + owner pubkey + sig). Parsed +
    /// applied by [`crate::directory`] / `Node::apply_dir_set`.
    ///
    /// Privacy: an @username / group listing is OPT-IN discovery metadata the owner CHOSE to publish (the
    /// same public category as today's @username handle) — it names no note, amount, key, or value. Ordinary
    /// payment privacy is untouched. cons: f(registrations in ONE block), never f(history); a few KB per
    /// user-created handle IN FLIGHT, consumed at graft into the in-memory directory projection.
    #[serde(default)]
    pub dir_set: Vec<u8>,
    /// ⭐⭐⭐ THE BLOCK'S AMM SET — every confidential-AMM settlement this block carries, bound to the id
        /// ⭐⭐⭐ THE BLOCK'S LETTER SET — the seventh carrier in the family above ([`Self::del_set`],
    /// [`Self::bond_set`], [`Self::dir_set`]): [`crate::letter::LETTER_CMS_PER_BLOCK`] x 32 bytes, ALWAYS
    /// (consensus refuses any other length on a non-genesis block), the on-chain anchor of the Letter
    /// messenger's DA content stream. Real sealed-letter commitments fill the front slots; the rest are
    /// producer-seeded cover commitments byte-indistinguishable from real ones, so the carried shape is
    /// CONSTANT and an observer counting a block learns nothing about real mail volume (digital-cash
    /// volume/timing privacy). The sealed blobs themselves NEVER ride the block — they travel gossip + the
    /// record layer's letter lane, fetched by commitment and verified against this set (a blob that does not
    /// hash to a committed value is refused, so backfilled mail is trustless). Overflow past the constant
    /// rides the NEXT block (a page that drains, never a bound that drops a message).
    ///
    /// cons (the arithmetic): IN FLIGHT 2,048 B/block x 172,800 blocks/day = ~354 MB/day of transient gossip,
    /// riding beside the existing (far larger) 256-tx cover gossip — none of it retained. AT REST on this
    /// field: 0 B/block beyond the DAG's own recent blocks (an O(1) node does not keep old blocks); the flat
    /// 32-byte letter accumulator is the only permanent state this field feeds. Blob-lane storage is governed
    /// by the record layer's EXISTING ladder bound (the same one note records live under), not a new axis.
    #[serde(default)]
    pub letter_set: Vec<u8>,
    /// ⭐ PRIVATE SHARDING §2.2 — one [`crate::nf_evidence::TagEvidence`] for every padded tag, in their order, cover tags too,
    /// so the list's length says nothing about real spends. Postcard. What lets a node decide a spend with no shard of the set.
    /// Dropped with the block's proofs below `WHOLE_KEEP`.
    /// cons: about 300 B per tag today and at most about 1.3 KB at 1e12 tags, in flight and in the proof-carrying window only.
    #[serde(default)]
    pub tag_evidence: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NullifierSnapshotV76 {
    /// The nullifier IMT root (32-byte little-endian limb encoding, `spend_frontier::leaf_to_cm_bytes`).
    pub root: [u8; 32],
    /// Occupied-leaf count of the accumulator (includes the initial `(0,0)` low leaf).
    pub count: u64,
    /// CONFIDENTIAL real-spend-blob accumulator (Ask 2 idle-privacy closure) so an O(1)-jumped joiner reproduces the
    /// per-block decoy stream in lockstep. NOT consensus-critical (the acc converges via the block carriers' adopt
    /// regardless); carried mesh-only (never RPC-served), so an RPC-observer still can't recompute idle-block decoys.
    /// `serde(default)` keeps pre-closure bundles decodable (they resume from the genesis accumulator seed).
    #[serde(default)]
    pub nf_cover_conf_acc: [u8; 32],
    /// SPARSE CUTOVER — the CERTIFIED sparse nullifier-acc root (count-free), so a #29-jumped node adopts the sparse
    /// spent-state in O(1) (`Node::adopt_sparse_snapshot`) instead of rebuilding it from the stream. Bound into
    /// `sync_binding` (tied to the decider-certified tip), so a peer cannot forge it.
    /// ⛔⛔ THE BINDING IS THE ONLY THING PROTECTING THIS FIELD. The comment here used to add *"a wrong
    /// value would ALSO be self-healed by the co-rebuild on the joiner's next `rebuild_nullifier_tree`"* —
    /// **a defence-in-depth that does not exist**: `rebuild_nullifier_tree` has no production caller (seam
    /// census §AN), so nothing re-derives this root after a jump. A claimed second layer is worse than no
    /// second layer, because it is what a reviewer weighs when deciding how hard the first one must hold.
    /// `serde(default)` keeps older
    /// (IMT-only) bundles decodable — a zero root just means "rebuild sparse from the stream" (no O(1) fast-path).
    #[serde(default)]
    pub sparse_root: [u8; 32],
    /// ⭐⭐ DB-353 P5 (§11.13 C4, §13.3 C-2) — THE FOLD-POINT NULLIFIER BAND at the server's band pointer
    /// (2^NF_BAND_BITS entries), the fold ordinal it waits at, and every awaiting step pointer..tip with its ADMITTED set
    /// (`None` = unknown at the server). A joiner installs them through `BandDoor::adopt_certified`, so it verifies relayed
    /// band steps from minute 0 instead of waiting on steps it never folded (§13.3 C-2: without the sets, every joiner and
    /// every restart through a bundle was STALE with no exit). Bound into `sync_binding` exactly as `sparse_root` is —
    /// the decider proves neither (the D01/Q2 residual, unchanged and stated).
    /// O1-FOOTPRINT-REVIEWED: 8 KB of band plus ≤ the door's lag cap × the 256-slot lane × 32 B (P7 holds the lag near
    /// SPINE_RING_LEN / 2, ≈ 256 KB), whatever the height. `serde(default)`: an older bundle carries none, and its joiner
    /// keeps its own band (it waits for a certified one; never a guess).
    #[serde(default)]
    pub band: Vec<crate::spend_frontier::Digest4>,
    #[serde(default)]
    pub band_next_ordinal: u64,
    #[serde(default)]
    pub band_awaiting: Vec<(u64, [u8; 32], Option<Vec<[u8; 32]>>)>,
    /// ⭐⭐⭐ THE DSOL TOKEN REGISTRY, CARRIED — count and peaks, its entire state.
    ///
    /// ⛔ A JUMPED NODE CANNOT REBUILD IT. Creations are chain objects in past blocks, and a #29 jump
    /// does not replay history, so a joiner that adopts everything else still comes up with an EMPTY
    /// registry — and the mint gate then refuses every honest mint on it, forever. Fail-closed, so nothing
    /// unregistered is admitted, but the node never participates in the asset layer again.
    ///
    /// ⛔ BOUND INTO `sync_binding` below, exactly like `sparse_root`, so a peer cannot hand a joiner a
    /// registry of its own choosing. Without that binding a relay could make a joiner believe any asset
    /// exists, which is the whole point of the gate.
    /// O1-FOOTPRINT-REVIEWED: bounded by crate::dsol::MMR_MAX_PEAKS — one peak per set bit of a u128
    /// count. `serde(default)` keeps pre-registry bundles decodable (they resume empty, which is correct).
    #[serde(default)]
    pub dsol_registry_peaks: Vec<(u32, [u8; 32])>,
    /// The registry's append count, beside the peaks it must describe.
    #[serde(default)]
    pub dsol_registry_count: u128,
    /// ⭐ NF-UNSPENT CHAIN ACC (A_tip) — the running `NfUnspentFold` acc over each block's `(block_pre, tags_digest)`,
    /// the O(1) endpoint a wallet's `prove_nf_absence_chain` binds to. A #29-jumped joiner CANNOT recompute it (that
    /// needs full history, O(N) — banned), so it is carried here and adopted VERBATIM, exactly like `sparse_root`.
    /// ⚠️ MUST be bound into `sync_binding` (node-decider's consensus domain) so a peer cannot forge it — until then a
    /// wrong value would ISLAND the joiner (tip agrees, A_tip stuck). `serde(default)` keeps older bundles decodable
    /// (a zero acc = the genesis seed = "no blocks folded yet"). ([[feedback_infinite_o1_fold_cardinal]])
    #[serde(default)]
    pub nf_unspent_acc: crate::spend_frontier::Digest4,
    /// ⭐ THE CERTIFIED UNSPENT-NOTE ROOT (deletion model) — the tree of present notes. A joiner CANNOT
    /// recompute it (that needs the receive/deletion stream it skipped), so it is carried and adopted
    /// verbatim, exactly like `nf_unspent_acc`. Adopting a root this node did not fold marks its catch-up
    /// map NOT_READY, which is what hands the ledger-replay self-heal its target. Bound into
    /// `sync_binding` (unforgeable). `serde(default)` keeps older bundles decodable (zero = genesis).
    /// ⭐ THE CERTIFIED NOTE-MEMBERSHIP FOLD, so a cold wallet folds only FORWARD.
    ///
    /// A `NoteMembershipCarrier` is O(1) PER STEP but a wallet joining at height N still has to step N block
    /// roots from the chain's start — 5.6ms each, so ~32s at 5,668 blocks and worse forever after. That is the
    /// whole cold-restore problem restated one level up. The fix is the same one #29 DSYNC already uses for
    /// consensus: the joiner ADOPTS a certified point and folds from there, so the walk is bounded by how far
    /// behind it is, not by how old the chain is.
    ///
    /// `(prev, root, acc)` is the tip transition; the acc is the start a carrier may be built from. Bound into
    /// `sync_binding`, so a peer cannot hand a joiner a forged start in which its own block root was already
    /// folded. `serde(default)` keeps older bundles decodable — a zero value means "start from genesis".
    /// O1-INFINITY-REVIEWED: three FIXED 4-limb accumulators, a compile-time constant size at 0 blocks or
    /// 10^18. Adopted verbatim, never rebuilt, never count-bounded.
    #[serde(default)]
    pub membership_tip: (crate::spend_frontier::Digest4, crate::spend_frontier::Digest4, crate::spend_frontier::Digest4),
    /// ⭐ THE BONDED VALIDATOR SET — the finality quorum, carried so a #29-jumped joiner can WEIGH the
    /// mesh's finality votes the instant it reaches tip. A joiner CANNOT recompute it (the admitting
    /// bond blocks are history it skipped, and the ladder prunes their per-ordinal rows), so it is
    /// carried and adopted verbatim, exactly like `nf_unspent_acc` — same island class: before this,
    /// a DSYNC joiner held `validators=0` forever, rejected every vote at `bond_of(voter)==0`, and
    /// reported `finalized_height=0` while fully converged (MEASURED live 2026-08-22). Bound into
    /// `sync_binding` (unforgeable — a peer cannot hand a joiner a stuffed or emptied quorum under a
    /// valid tip proof). Deterministically sorted (`ValidatorSet::export_state`). Bounded by the
    /// CURRENT validator set — never a history term. `serde(default)` keeps older bundles decodable.
    #[serde(default)]
    pub bonded_validators: Vec<([u8; 32], u128)>,
    /// ⭐ SATOSHI §6 — the FINALITY seats (USDm bonds, free membership seats): certified beside the custody set.
    #[serde(default)]
    pub finality_validators: Vec<([u8; 32], u128)>,
    /// ⭐ G2b (lane a 2026-10-22) — THE VIEW AT A HEIGHT (`ValidatorSet::seat_activations`): the height each seat kind
    /// activates for finality and the departed rows within retention `(id, weight, active_from, active_until)`. Without them
    /// a resumed / jumped node judged every seat active from 0 and read a different quorum than a node that watched the
    /// seat land. `serde(default)`: a pre-G2b carrier leaves every seat active from 0, as it was judged before.
    #[serde(default)]
    pub custody_seat_active_from: Vec<([u8; 32], u64)>,
    #[serde(default)]
    pub finality_seat_active_from: Vec<([u8; 32], u64)>,
    #[serde(default)]
    pub departed_custody_seats: Vec<([u8; 32], u128, u64, u64)>,
    #[serde(default)]
    pub departed_finality_seats: Vec<([u8; 32], u128, u64, u64)>,
    /// ⭐ §BR-3 17.3 — the SAT delegated to each custody seat (inside `bonded_validators`' weights), certified beside the
    /// seats so a jumped node keeps each seat's OWN locked weight apart from its delegations. Pre-sorted
    /// (`ValidatorSet::delegations`); bound into `sync_binding`.
    #[serde(default)]
    pub seat_words: Vec<crate::validator::SeatWords>,
    /// Permanently slashed ids — carried with the set so a jumped node also refuses a barred
    /// validator's re-admission (the bar is part of the quorum's meaning). Bound into `sync_binding`.
    #[serde(default)]
    pub slashed_validators: Vec<[u8; 32]>,
    /// Total bond burned by slashing (observability, travels with the set). Bound into `sync_binding`.
    #[serde(default)]
    pub slashed_bond_burned: u128,
    /// The #75 confidential bonded-stake accumulator digest. Bound into `sync_binding`.
    #[serde(default)]
    pub validator_bond_commit: crate::spend_frontier::Digest4,
    /// Per-validator bridge-custody points, so the adopter derives the SAME reserve key-aggregate as
    /// the mesh (fail-closed otherwise: no custody, no reserve address). Bound into `sync_binding`.
    #[serde(default)]
    pub validator_custody: Vec<([u8; 32], Vec<u8>, [u8; 32])>,
    /// Per-bonded-custodian ML-KEM encapsulation keys (from each member's SIGNED seat header), so a jumped
    /// node can SEAL a peg-in delta to the quorum and run `/peg_in_execute` at all (`crate::peg_attest`).
    /// Bound into `sync_binding` like the custody points (a relay must not swap in its own ek and read
    /// deltas meant for a custodian). Bounded by the current custodian set — never a history term.
    /// O1-FOOTPRINT-REVIEWED: bounded by PEG_ATTEST_SEALED_MAX (one per bonded custodian)
    #[serde(default)]
    pub validator_kem_eks: Vec<([u8; 32], Vec<u8>)>,
    /// ⭐ SAFE AT SCALE — each bonded custodian's custody SEAT (`ValidatorSet::custody_seats`, sorted by id), certified
    /// beside the seats: a jumped node reads its custody vaults from these, so it sits every custodian in the vault a
    /// node that followed the chain does. Bound into `sync_binding` (a relay that moved a seat would move a custodian to
    /// another vault's quorum). Bounded by the current custodian set — never a history term.
    #[serde(default)]
    pub custody_seat_numbers: Vec<([u8; 32], u64)>,
    /// ⭐ THE PEG LEDGER'S CERTIFIED VIEW (§DD, 2026-09-17). A joiner that JUMPS never replays the peg
    /// transactions it skipped, so before this the reserve/minted commitments it held after a jump were its
    /// own stale (or genesis) values: a jumped custodian could neither attest nor execute against the
    /// chain's real reserve, and an executor's published mint rode a chain it then left (DB-5). Bound
    /// into `sync_binding`, so a bundle cannot hand a joiner a forged reserve. Fixed width: three digests
    /// and three parameters. The one-time-use id sets (`spent_burns`, deposit ids, `released`,
    /// `liquidated`) are NOT here — kill list §DD names the nullifier accumulator they must move into.
    pub peg_reserve_commit: crate::spend_frontier::Digest4,
    pub peg_minted_commit: crate::spend_frontier::Digest4,
    pub peg_reserve_hwm_commit: crate::spend_frontier::Digest4,
    /// §DD-b (2026-09-18): the (one-time id, kind) pairs of the peg transitions the certified chain applied
    /// most recently — deposits minted, burns, releases, liquidations — so a JOINER inherits the replay
    /// guard for them instead of an empty RAM-only set (the jumped-majority double-mint edge). Bound into
    /// `sync_binding`. O1-FOOTPRINT-REVIEWED: bounded by APPLIED_ONE_TIME_ID_RING_MAX
    pub applied_one_time_ids: Vec<([u8; 32], u8)>,
    pub peg_ratio_bps: u32,
    pub peg_redeem_floor_bps: u32,
    pub peg_yield_rate_bps: u32,
    /// ⭐⭐ DB-251 — THE CHAIN'S PRICE MARKS, (asset id, price, epoch), one per priced asset. A #29-jumped joiner
    /// never applies the `Class::PriceMark` objects it skipped, so without this it stood on its OWN marks (none
    /// when fresh) while every other node stood on the chain's. Under DB-124 a jumped validator then refused
    /// every mint until the next epoch's mark (≤ 1,200 blocks). Bound into `sync_binding` like the reserve beside
    /// it, so a bundle cannot hand a joiner a forged price. O1-FOOTPRINT-REVIEWED: bounded by the registered-asset
    /// set, like `wrapped_assets` — no term in height.
    #[serde(default)]
    pub peg_price_marks: Vec<(u32, u128, u64)>,
    /// ⭐ DB-259 — THE CHAIN'S BOND LOCKS, sorted by validator id: each bonded validator's maturity anchor
    /// (`bond_height`) and its locked collateral note (`bond_locked`). The bundle used to carry each validator's
    /// WEIGHT and nothing of its LOCK. A jumper then read a missing anchor as "legacy, matured", released an
    /// immature unbond that every other node refuses, and could not justify the returned note DB-257 carries.
    /// Validator weight and the unbond block's record then diverged between honest nodes.
    #[serde(default)]
    pub bond_heights: Vec<([u8; 32], u64)>,
    #[serde(default)]
    pub bond_locked_notes: Vec<([u8; 32], Vec<u8>)>,
    /// ⭐ DB-274 P2 (§8.7) — THE CHAIN'S UNBONDING COLLATERAL, sorted by validator id: each collateral bonding whose
    /// weight left at its unbond's fold and whose note waits out the evidence window (`Node::unbond_window`). Chain
    /// state like `bond_locked_notes`: a jumper without it would never release the note (the owner's collateral
    /// frozen on that node while every peer returns it) and could not burn it when late evidence folds. Bound into
    /// `sync_binding` beside the locks. O1-FOOTPRINT-REVIEWED: at most one entry per validator that held a collateral
    /// bond — bounded by the bonded set, never by height.
    #[serde(default)]
    pub unbonding: Vec<([u8; 32], crate::node::Unbonding)>,
    /// ⭐ DB-271 — THE CHAIN'S WRAPPED-ASSET REGISTRY, sorted by asset id: (asset, reserve commit, minted commit,
    /// ratio bps, reserve high-water-mark commit). The bundle carried six peg values (§DD) and the price marks
    /// (DB-251) and nothing of the per-asset registry, so a jumper refused every wrapped mint the chain applies
    /// and its per-asset PSM state diverged. O1-FOOTPRINT-REVIEWED: bounded by the registered-asset set.
    #[serde(default)]
    pub peg_wrapped_assets: Vec<(u32, crate::spend_frontier::Digest4, crate::spend_frontier::Digest4, u32, crate::spend_frontier::Digest4)>,
    /// ⭐ LIQUIDATION §10 — every PSM's stability-pool words `(asset, T, P, S, epoch)`, sorted by asset. Bound into the
    /// sync binding like the wrapped registry. O1-FOOTPRINT-REVIEWED: bounded by the registered PSM set.
    #[serde(default)]
    pub peg_pools: Vec<(u32, crate::peg::PoolWords)>,
    /// ⭐ IONSWAP POOLS — the three chain-derived values a DSYNC joiner never held (A-F50, found by the bundle-coverage
    /// census 2026-11-12: every node that watched the chain holds the real pool book; a joiner without these refuses every
    /// settlement its peers apply). Bound into `sync_binding`. O1-FOOTPRINT-REVIEWED: `ion_pending` bounded by
    /// `ION_PENDING_MAX` (a constant); the scalars are fixed width.
    #[serde(default)]
    pub peg_ion_pending: Vec<crate::ion_pool_tx::IonPending>,
    #[serde(default)]
    pub peg_ion_usdm_held: u64,
    #[serde(default)]
    pub peg_ion_pools: u64,
    /// ⭐ THE LETTER ACCUMULATOR — the consensus anchor of the Letter DA content stream (the running fold of
    /// every block's carried `letter_set` in canonical order). A #29-jumped joiner CANNOT recompute it (that
    /// needs the history it skipped), so it is carried and adopted VERBATIM, exactly like `nf_unspent_acc` —
    /// same island class. Bound into `sync_binding` (unforgeable: a peer cannot hand a joiner a forged letter
    /// anchor under a valid tip proof). The serde default IS the genesis seed, so an older bundle with no
    /// letter field decodes straight to the correct start value — no read-side sentinel anywhere.
    #[serde(default = "letter_acc_seed")]
    pub letter_acc: [u8; 32],
    /// The CERTIFIED directory accumulator (apply-order fold over every @username/group/profile sign-up) —
    /// the registry endpoint a jumped joiner refills to through the verified door. A pre-directory bundle
    /// decodes to the genesis seed (refill disarmed — nothing certified to chase).
    #[serde(default = "dir_acc_seed")]
    pub dir_acc: [u8; 32],
    /// ⭐ DB-357 part 1 — three chain-derived values a DSYNC joiner never held (the sync census listed them), each
    /// constant-size and bound into `sync_binding` exactly as §DD / DB-251 / DB-259 / DB-271 are:
    /// the retention endowment's commitment (one opaque digest; discloses no amount), …
    #[serde(default)]
    pub peg_retention_endowment_commit: crate::spend_frontier::Digest4,
    /// … the L2 settlement root (32 B), …
    #[serde(default)]
    pub l2_state_root: [u8; 32],
    /// … and the ROOT-HISTORY anchor spine (`PoseidonSpendFrontier::peaks_hex`: count ‖ O(DEPTH) peaks, 2,088 B —
    /// height-invariant). A joiner that restores it holds the same `root_history_root()` a watching node folds
    /// into every validity verify; the adopt door refuses a spine that does not parse.
    #[serde(default)]
    pub root_history_peaks_hex: String,
    /// ⭐ SATOSHI — the chain's issued SAT total and pendulum snapshot `(epoch + 1, bonders' share bps)`, the words of
    /// `PegLedger::sat_census`. A jumper never folded the rewards or the epoch boundary it skipped: without them it held 0
    /// issued (crediting rewards past the cap the chain reached) and no snapshot (custody yield at a rate no peer pays).
    /// Bound into `sync_binding` like the reserve. Fixed width: 8 + 8 + 4 bytes, no term in height.
    #[serde(default)]
    pub peg_sat_issued: u64,
    #[serde(default)]
    pub peg_pendulum: (u64, u32),
    /// ⭐ §BR — the §BR ledger words (`peg::PegBrWords`), bound into `sync_binding` by their digest.
    #[serde(default)]
    pub peg_br: crate::peg::PegBrWordsV76,
    /// ⭐ G2g-r2a — the serving node's QUANTIZED nullifier fold base `(base_acc, base_seq, base_prev, boundary)`: the base
    /// its spend gate admits carriers at, the base before it, and the window cut both stand on. A DSYNC joiner that set its
    /// base to the adopt-instant A_tip refused every crawler's carrier for up to two quanta (MEASURED f3-tail-small-4.log:
    /// n0/n1 at seq 0 vs the adopted n2 at 1358). The joiner holds it PENDING and switches only when the span members it
    /// pages from `boundary` reproduce A_tip from `base_acc` — never on the bundle's word. Bound into `sync_binding`; 144 B.
    #[serde(default)]
    pub nf_fold_base_words: (crate::spend_frontier::Digest4, u64, crate::spend_frontier::Digest4, u64),
    /// ⭐ G2g-r2a step 2 — the serving node's FOLD-SPAN MEMBERS `(id, blue_work, blue_score)`, ascending by (score, id):
    /// every block counted into A_tip under the current base generation (`Node::nf_span_member`). A below-anchor body's
    /// blue score is not derivable from hash links at DAG width > 1, so a joiner can only step its base on the crawler's
    /// quantum if the bundle names these; it pages each body by id and keeps it at the listed score (the same trust class
    /// as `FoldCarry.ancestors`). Bound into `sync_binding` as one fixed-width digest. ≤ (keep_depth + span) × 56 B.
    #[serde(default)]
    pub nf_fold_span: Vec<([u8; 32], u128, u64)>,
    /// ⭐ A-F114 UPGRADE (U2, docs/SPENT-SET-GROWTH-DEEP-AUDIT-20261122.md) — THE CANONICAL CHAIN this state stands on: its next
    /// record index, its end, the judged window's digest and its record counters. In `state_digest_parts`, so the join door's
    /// 32 mined vouchers vouch it, and in `sync_binding`. The window's records travel apart (bulk kind 33), each checked against
    /// this end link by link. Zero on today's chain (the switch off). 80 B. `serde(default)` only lets an older bundle decode:
    /// a stripped or zeroed field changes the state digest, so the join door counts no voucher for it and nothing adopts.
    #[serde(default)]
    pub canon: CanonStateV76,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SyncStateV76 {
    /// ⭐ THE PROVEN ACCUMULATED WORK, carried out of the certificate. Fork choice reads THIS, never the
    /// bundle's declared `blue_work` — a header's weight is a number the server typed, and the whole
    /// point of the certificate is that this one is not.
    pub proven_work: u128,
    pub tip: BlockId,
    pub blue_score: u64,
    pub frontier_root: [u8; 32],
    pub height: u64,
    /// The CERTIFIED nullifier spent-state (Gap2), carried and bound into `sync_binding`.
    /// ⛔ NOT INSTALLED ANYWHERE — see [`NullifierSnapshotV76`]. The adopter takes `nullifier_count` (into
    /// `nf_blocks`/`nf_leaves`/`nf_fold_seq`) and gets its double-spend gate from `sparse_root` below.
    /// The retired IMT (`nullifier_tree`) is called by nothing in production.
    pub nullifier_root: [u8; 32],
    pub nullifier_count: u64,
    /// SPARSE CUTOVER — the CERTIFIED sparse nullifier-acc root the adopter installs O(1) via
    /// [`crate::node::Node::adopt_sparse_snapshot`], so a jumped node's sparse double-spend gate is warm immediately
    /// (no rebuild). Bound into `sync_binding`; a zero value (older bundle) means "rebuild sparse from the stream".
    pub sparse_root: [u8; 32],
    /// ⭐ DB-353 P5 — the certified band, the fold ordinal it waits at, and the awaiting steps with their admitted sets
    /// (see [`NullifierSnapshotV76::band`]), installed by the adopter through `BandDoor::adopt_certified`.
    pub band: Vec<crate::spend_frontier::Digest4>,
    pub band_next_ordinal: u64,
    pub band_awaiting: Vec<(u64, [u8; 32], Option<Vec<[u8; 32]>>)>,
    /// ⭐ THE DSOL TOKEN REGISTRY, CARRIED — see `NullifierSnapshotV76`'s copy for why a jumped node cannot
    /// rebuild it and why it is bound into `sync_binding`.
    /// O1-FOOTPRINT-REVIEWED: bounded by crate::dsol::MMR_MAX_PEAKS — one peak per set bit of a u128 count.
    pub dsol_registry_peaks: Vec<(u32, [u8; 32])>,
    /// The registry's append count, beside the peaks it must describe.
    pub dsol_registry_count: u128,
    /// The CONFIDENTIAL real-spend-blob accumulator (Ask 2 idle-privacy closure) the adopter installs so its
    /// per-block decoy stream stays in lockstep with the mesh from the instant it jumps to tip.
    pub nf_cover_conf_acc: [u8; 32],
    /// The verified chain's genesis identity, so the adopter can converge its OWN genesis/chain_id onto the
    /// canonical chain it just proved (a fresh node's plain-genesis bootstrap becomes the canonical genesis).
    pub genesis_commit: Vec<u8>,
    /// The CERTIFIED nf-unspent chain acc (A_tip) the adopter installs, so a jumped node's O(1) absence-proof
    /// endpoint is correct the instant it reaches tip — no history replay. Bound into `sync_binding` above so a peer
    /// cannot forge it (island fix). A zero value (older bundle) = the genesis seed.
    /// O1-INFINITY-REVIEWED: a FIXED 4-limb (32-byte) accumulator, not a per-item store — its size is a compile-time
    /// constant at 0 blocks OR 10^18 (it is the one folded root, never count-bounded); adopted verbatim, never rebuilt.
    pub nf_unspent_acc: crate::spend_frontier::Digest4,
    /// The CERTIFIED unspent-note root (deletion model) the adopter installs; a foreign value flips its
    /// catch-up map NOT_READY and the ledger-replay self-heal converges it to this exact root.
    /// The CERTIFIED note-membership tip `(prev, root, acc)` the adopter installs, so a wallet talking to a
    /// jumped node can build a carrier from a start that node actually vouches for.
    /// O1-INFINITY-REVIEWED: three FIXED 4-limb accumulators, constant at any height; adopted, never rebuilt.
    pub membership_tip: (crate::spend_frontier::Digest4, crate::spend_frontier::Digest4, crate::spend_frontier::Digest4),
    /// The CERTIFIED bonded validator set (finality quorum) the adopter installs verbatim — what lets a
    /// jumped node weigh finality votes immediately (see the `NullifierSnapshotV76` field doc).
    pub bonded_validators: Vec<([u8; 32], u128)>,
    /// ⭐ SATOSHI §6 — the FINALITY seats (USDm bonds, free membership seats): certified beside the custody set.
    pub finality_validators: Vec<([u8; 32], u128)>,
    /// G2b: the seats' activation heights and departed rows, certified beside them (see `NullifierSnapshotV76`).
    pub custody_seat_active_from: Vec<([u8; 32], u64)>,
    pub finality_seat_active_from: Vec<([u8; 32], u64)>,
    pub departed_custody_seats: Vec<([u8; 32], u128, u64, u64)>,
    pub departed_finality_seats: Vec<([u8; 32], u128, u64, u64)>,
    /// §BR-3 17.3: each custody seat's delegated weight, certified beside the seats (see `NullifierSnapshotV76`).
    pub seat_words: Vec<crate::validator::SeatWords>,
    pub slashed_validators: Vec<[u8; 32]>,
    pub slashed_bond_burned: u128,
    pub validator_bond_commit: crate::spend_frontier::Digest4,
    pub validator_custody: Vec<([u8; 32], Vec<u8>, [u8; 32])>,
    /// The CERTIFIED custodian encapsulation keys the adopter installs beside the custody points.
    /// O1-FOOTPRINT-REVIEWED: bounded by PEG_ATTEST_SEALED_MAX (one per bonded custodian)
    pub validator_kem_eks: Vec<([u8; 32], Vec<u8>)>,
    /// SAFE AT SCALE — the CERTIFIED custody seat numbers the adopter installs beside the seats (its custody vaults are
    /// read from them). O1-FOOTPRINT-REVIEWED: one row per bonded custodian.
    pub custody_seat_numbers: Vec<([u8; 32], u64)>,
    /// ⭐ THE PEG LEDGER'S CERTIFIED VIEW (§DD, 2026-09-17). A joiner that JUMPS never replays the peg
    /// transactions it skipped, so before this the reserve/minted commitments it held after a jump were its
    /// own stale (or genesis) values: a jumped custodian could neither attest nor execute against the
    /// chain's real reserve, and an executor's published mint rode a chain it then left (DB-5). Bound
    /// into `sync_binding`, so a bundle cannot hand a joiner a forged reserve. Fixed width: three digests
    /// and three parameters. The one-time-use id sets (`spent_burns`, deposit ids, `released`,
    /// `liquidated`) are NOT here — kill list §DD names the nullifier accumulator they must move into.
    pub peg_reserve_commit: crate::spend_frontier::Digest4,
    pub peg_minted_commit: crate::spend_frontier::Digest4,
    pub peg_reserve_hwm_commit: crate::spend_frontier::Digest4,
    /// §DD-b (2026-09-18): the (one-time id, kind) pairs of the peg transitions the certified chain applied
    /// most recently — deposits minted, burns, releases, liquidations — so a JOINER inherits the replay
    /// guard for them instead of an empty RAM-only set (the jumped-majority double-mint edge). Bound into
    /// `sync_binding`. O1-FOOTPRINT-REVIEWED: bounded by APPLIED_ONE_TIME_ID_RING_MAX
    pub applied_one_time_ids: Vec<([u8; 32], u8)>,
    pub peg_ratio_bps: u32,
    pub peg_redeem_floor_bps: u32,
    pub peg_yield_rate_bps: u32,
    /// DB-251 — the CERTIFIED price marks the adopter installs verbatim (see the `NullifierSnapshotV76` field doc).
    pub peg_price_marks: Vec<(u32, u128, u64)>,
    /// DB-259 — the CERTIFIED bond locks (maturity anchors and locked notes) the adopter installs verbatim (see the
    /// `NullifierSnapshotV76` field doc).
    pub bond_heights: Vec<([u8; 32], u64)>,
    pub bond_locked_notes: Vec<([u8; 32], Vec<u8>)>,
    /// DB-274 P2 (§8.7) — the CERTIFIED unbonding collateral the adopter installs verbatim (see the
    /// `NullifierSnapshotV76` field doc).
    pub unbonding: Vec<([u8; 32], crate::node::Unbonding)>,
    /// DB-271 — the CERTIFIED wrapped-asset registry the adopter installs verbatim (see the `NullifierSnapshotV76`
    /// field doc).
    pub peg_wrapped_assets: Vec<(u32, crate::spend_frontier::Digest4, crate::spend_frontier::Digest4, u32, crate::spend_frontier::Digest4)>,
    /// LIQUIDATION §10 — the CERTIFIED stability-pool words the adopter installs verbatim.
    pub peg_pools: Vec<(u32, crate::peg::PoolWords)>,
    /// A-F50 — the CERTIFIED IonSwap pool book the adopter installs verbatim (see the `NullifierSnapshotV76` field doc).
    /// Bound into `sync_binding`.
    pub peg_ion_pending: Vec<crate::ion_pool_tx::IonPending>,
    pub peg_ion_usdm_held: u64,
    pub peg_ion_pools: u64,
    /// The CERTIFIED letter accumulator the adopter installs verbatim — the Letter stream anchor
    /// (see the `NullifierSnapshotV76` field doc). Bound into `sync_binding`, so it cannot be forged.
    pub letter_acc: [u8; 32],
    /// The CERTIFIED directory accumulator — on mismatch with the local fold, the adopter resets its
    /// registry and refills to exactly this endpoint through the verified door. Bound into `sync_binding`.
    pub dir_acc: [u8; 32],
    /// DB-357 part 1 — the CERTIFIED retention-endowment commitment, L2 settlement root and root-history spine the
    /// adopter installs verbatim (see the `NullifierSnapshotV76` field docs). Bound into `sync_binding`.
    pub peg_retention_endowment_commit: crate::spend_frontier::Digest4,
    pub l2_state_root: [u8; 32],
    pub root_history_peaks_hex: String,
    /// ⭐ SATOSHI — the CERTIFIED issued SAT total and pendulum snapshot the adopter installs verbatim (see the
    /// `NullifierSnapshotV76` field doc). Bound into `sync_binding`.
    pub peg_sat_issued: u64,
    pub peg_pendulum: (u64, u32),
    /// ⭐ §BR — the §BR ledger words (`peg::PegBrWords`), bound into `sync_binding` by their digest.
    #[serde(default)]
    pub peg_br: crate::peg::PegBrWordsV76,
    /// G2g-r2a — the CERTIFIED quantized fold base words the adopter holds PENDING (see the `NullifierSnapshotV76` field doc).
    pub nf_fold_base_words: (crate::spend_frontier::Digest4, u64, crate::spend_frontier::Digest4, u64),
    /// G2g-r2a — the CERTIFIED fold-span members (id, blue_work, blue_score) whose bodies the adopter places before it
    /// switches to `nf_fold_base_words`. Bound into `sync_binding` (`fold_span_digest`).
    pub nf_fold_span: Vec<([u8; 32], u128, u64)>,
    /// ⭐ A-F114 U2 — the CERTIFIED canonical chain (see the `NullifierSnapshotV76` field doc); the adopter pulls its window.
    #[serde(default)]
    pub canon: CanonStateV76,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct NodeSnapshotV76 {
    /// Layout guard — a mismatch means "ignore this snapshot".
    pub schema: u32,
    /// Genesis-parity guard — refuse a snapshot minted under a different genesis (anti chain-split).
    pub genesis_commit: Vec<u8>,
    /// The checkpoint tip, re-installed via `Dag::add_anchor` (no parent history needed). O(1).
    pub tip_block: BlockV76,
    /// The tip's accumulated PoUW blue-work + blue-score (so the reorg/ordering math resumes apples-to-apples).
    /// Fixed-width big-endian (16/8 bytes) so the snapshot length never creeps up with height — true constant size.
    #[serde(with = "fixed_u128")]
    pub blue_work: u128,
    #[serde(with = "fixed_u64")]
    pub blue_score: u64,
    /// Selected-chain length at the tip (the reported height). Fixed-width big-endian (8 bytes), height-invariant.
    #[serde(with = "fixed_u64")]
    pub height: u64,
    // note_index REMOVED (no-growth, user 2026-07-14): the node keeps NO accumulated note set on disk or in RAM
    // — the frontier roots below are the sole note commitment, and note ciphertexts are peer-sampled DA (#27 DAS).
    // note_clues REMOVED (no-growth brick 3): the OMR detection-clue index is DA/acceleration data, not consensus —
    // it grew O(notes). It is now a BOUNDED in-RAM serve-cache (`Node::note_clues`, front-evicted), refilled forward
    // from the tx stream on restart; an evicted clue is peer-served (#27 DAS) or the wallet decap-scans (the clue is
    // only a pre-decap acceleration hint, never a correctness requirement). Not persisted ⇒ snapshot O(1) in notes.
    /// Locked validator-bond notes (value that backs weight, not independently spendable).
    pub bond_locked: HashMap<[u8; 32], Vec<u8>>,
    /// Bond HEIGHT per validator id — the anchor the unbond-DELAY (`stake_lock_blocks`) is measured from, so the
    /// bond lock survives a restart. `#[serde(default)]` = an older snapshot with no bond_height loads as empty
    /// (those legacy bonds are treated as matured — liveness-safe; new bonds record + enforce the delay).
    #[serde(default)]
    pub bond_height: HashMap<[u8; 32], u64>,
    /// v25 — THE BONDED VALIDATOR SET, deterministically sorted (see `ValidatorSet::export_state`): the
    /// finality quorum itself. Persisting only `bond_locked` kept the VALUE across restarts while the
    /// WEIGHT vanished — a resumed node had money locked for validators it no longer recognized, votes
    /// were rejected at `bond_of(voter)==0`, and finality died on every reboot. O(validators).
    #[serde(default)]
    pub bonded_validators: Vec<([u8; 32], u128)>,
    /// ⭐ SATOSHI §6 — the FINALITY seats (USDm bonds, free membership seats): certified beside the custody set.
    #[serde(default)]
    pub finality_validators: Vec<([u8; 32], u128)>,
    /// ⭐ G2b (lane a 2026-10-22) — THE VIEW AT A HEIGHT (`ValidatorSet::seat_activations`): the height each seat kind
    /// activates for finality and the departed rows within retention `(id, weight, active_from, active_until)`. Without them
    /// a resumed / jumped node judged every seat active from 0 and read a different quorum than a node that watched the
    /// seat land. `serde(default)`: a pre-G2b carrier leaves every seat active from 0, as it was judged before.
    #[serde(default)]
    pub custody_seat_active_from: Vec<([u8; 32], u64)>,
    #[serde(default)]
    pub finality_seat_active_from: Vec<([u8; 32], u64)>,
    #[serde(default)]
    pub departed_custody_seats: Vec<([u8; 32], u128, u64, u64)>,
    #[serde(default)]
    pub departed_finality_seats: Vec<([u8; 32], u128, u64, u64)>,
    /// v25 — permanently slashed ids (equivocation bar survives a restart; a slashed validator must
    /// never re-admit just because the process cycled).
    #[serde(default)]
    pub slashed_validators: Vec<[u8; 32]>,
    /// v25 — total bond burned by slashing (observability; leaves the bonded weight forever).
    #[serde(default)]
    pub slashed_bond_burned: u128,
    /// v25 — the #75 confidential bonded-stake accumulator digest (value-hiding Poseidon commitment).
    #[serde(default)]
    pub validator_bond_commit: crate::spend_frontier::Digest4,
    /// v25 — per-validator bridge-custody points (secp33, ed32) so the reserve key-aggregate resumes
    /// with the set instead of waiting for re-registration.
    #[serde(default)]
    pub validator_custody: Vec<([u8; 32], Vec<u8>, [u8; 32])>,
    // note_frontier REMOVED (no-growth brick 5): the redundant blake3 note-membership tree (a second tree over the
    // SAME note_cm leaves) is gone. The Poseidon `spend_frontier` below is now the SOLE note tree — it is what the
    // wallet proves membership against AND what the block header commits as `frontier_root`. One tree, not two.
    /// The Poseidon note-membership accumulator (the sole note tree; header `frontier_root` == its root).
    pub spend_frontier: PoseidonSpendFrontier,
    /// The ROOT-HISTORY accumulator (one leaf per block = that block's spend anchor). O(DEPTH) peaks, so persisting
    /// it is no-growth; a restart RESUMES it (never rebuilds from history) so wallets' receipt anchors stay provable.
    pub root_history: PoseidonSpendFrontier,
    /// ⭐⭐⭐ CIRCULATING-NOTE RECORDS — the deletion model applied to the RECORD store. MEASURED FIVE
    /// times on 2026-08-13: every mesh roll destroyed the RAM records of notes created before it, making
    /// them membership-unprovable (unspendable) and invisible to fresh-seed restore — send #6's value hit
    /// this class twice in one evening, once from MY own fix-deploy roll. Persist ONLY the records whose
    /// notes are STILL PRESENT in the unspent tree: `(rid, ordinal, notes, targets)` per circulating
    /// record. SUPPLY-BOUNDED, not history-bounded — a spent note's record leaves this set exactly as its
    /// leaf leaves the tree, so this is the SAME accepted class as `unspent_path_nodes` (the retracted
    /// P4′c was a FULL history ledger; this is the O(circulating) working set). cons: snapshot grows
    /// ~1.2KB per circulating note (beside the map's ~8KB/note), and snapshot save walks records × notes
    /// once per save. `serde(default)` keeps old snapshots loading.
    #[serde(default)]
    pub circulating_records: Vec<(u64, u64, Vec<u8>, Vec<u8>)>,
    /// ⭐ §20.2 (schema 54): each saved record's COVER KEY `(rid, key)` — what its cover regenerates under after a restart;
    /// a row with no entry takes the idle key (a regenerated idle row). Same bound as `circulating_records`.
    #[serde(default)]
    pub record_cover_keys: Vec<(u64, [u8; 32])>,
    /// v26 (user-authorized 2026-08-24, versioned by the SNAPSHOT_SCHEMA = 26 bump): filed mail bytes per
    /// retained record — same class and bound as `circulating_records` directly above, so a restart keeps
    /// mail exactly as it keeps balances.
    #[serde(default)]
    pub letter_columns: LetterColumns,

    /// ⭐ THE A-TIP FOLD CURSOR. Without this a restart reset `nf_fold_seq` to 0 while the DA still held every
    /// `<seq>.fold` record, so the serve — correctly bounded by "what THIS chain has folded" — cut the stream to
    /// nothing and EVERY wallet's absence proof failed with "stream unavailable". A resumed node looked perfectly
    /// healthy (right tip, right height, records on disk) while being unable to let anyone spend. Persisted
    /// alongside the accumulator it indexes so a restart RESUMES the fold instead of silently truncating it.
    #[serde(default)]
    pub nf_fold_seq: u64,
    /// The O(1) account-DA accumulator. Persisted for the same reason `nf_fold_seq` is: a restart that reset it
    /// would have the node commit a zero root on a chain whose earlier blocks committed live values, so its
    /// headers would disagree with its own history and with every peer that stayed up.
    #[serde(default)]
    pub account_acc: [u8; 32],
    /// The O(1) note-membership accumulator. Persisted for the same reason the others are: a restart that
    /// reset it would have the node advertise a value no wallet's carrier could ever match, silently breaking
    /// every membership proof against this node.
    #[serde(default)]
    pub membership_acc: crate::spend_frontier::Digest4,
    /// G1c (2026-10-22, lane a): the LAST membership fold transition `(prev, root)` — `membership_acc` is
    /// `note_membership_step_new_acc(prev, root)`. Its one live writer is the record fold; without a restore site a
    /// restarted node served the construction zeros over `/get_membership_acc` and in every bundle's
    /// `SyncStateV76.membership_tip`, a transition no chain made. Restored only when the pair folds to `membership_acc`
    /// (a planted pair installs nothing); zero/zero = never folded, the construction value. 64 fixed bytes per snapshot.
    #[serde(default)]
    pub membership_tip_prev: crate::spend_frontier::Digest4,
    #[serde(default)]
    pub membership_tip_root: crate::spend_frontier::Digest4,
    /// ⛔⛔⛔ THE DA ADDRESS FRONTIER — one past the highest record address this chain has written.
    ///
    /// Left out of the snapshot, this came back as 0 on every restart, and `pq_notes_from` clamps its range
    /// to it — so a resumed node served ZERO notes even though the record files were sitting on its disk.
    /// Reproduced end to end: a funded seed restored to 2.5 USDm, the node restarted on the same datadir, and
    /// the SAME seed restored to 0 with the serve reporting `top = 0`. The notes were never gone; the bound
    /// that says where to look for them was. `#[serde(default)]` so a snapshot written before this field
    /// still loads (it resumes at 0 exactly as it does today, never worse).
    #[serde(default)]
    pub da_top: u64,
    /// The lowest record address written, the other end of the same frontier.
    #[serde(default)]
    pub da_base: u64,
    /// How far this node had RECORDED (dense record count). Restored on resume so the node knows its true
    /// position and can ask peers for the records it is missing — see the v23 note on `SNAPSHOT_SCHEMA`.
    #[serde(default)]
    pub served_seq: u64,
    // The ROOT-HISTORY anchor RELAY (`recent_root_history`) is the CORRECT-ARCHITECTURE no-growth fix: it is NOT
    // persisted — it is a non-authoritative serve-cache, exactly like `recent_blocks`/`last_served_block`. As a
    // persisted `Vec` it grew O(blocks) below the window cap (200→2,000 entries), an unbounded no-growth violation.
    // The authoritative anchor state is `root_history` (fixed-width O(DEPTH) peaks, above). A wallet does NOT depend
    // on this relay to stay spendable: its note copath is FROZEN against its receipt anchor at receipt and never
    // needs the stream again ([[project_root_history_retires_window]] — a note spent 554 blocks past the window in
    // the 7/7 harness). On resume the relay is empty and refills FORWARD; any peer serves the constant
    // `root_history_from` broadcast for a wallet still building its initial copath (#27 DAS / trustless-liveness).
    // The snapshot is thus purely a FIXED set of frontier peaks + counters — byte-identical at any height.
    /// ⛔ RETIRED 2026-10-04 — the staked-note accumulator. Nothing fed it (the wallet's `stake_notes` encoder was
    /// retired by DB-237's private stake; its census pin asserts no body names it), it was appended at GRAFT in
    /// arrival order (two nodes grafting siblings oppositely held different roots), a DSYNC jumper never inherited it
    /// (the bundle-coverage census's last uncovered field), and its served count was a volume gauge the digital-cash
    /// cardinal forbids. The node holds no stake frontier any more; this slot stays for the checkpoint's positional
    /// encoding, is always written EMPTY and is ignored on resume.
    pub stake_frontier: PoseidonSpendFrontier,
    // nullifier_imt (the FULL O(spends) indexed-Merkle tree) REMOVED from the snapshot (no-growth brick 2). It was
    // an O(spends) DA structure in the consensus checkpoint; the snapshot now carries ONLY the O(1) `nullifier_acc`
    // (root+count) below — the SOLE double-spend authority a verifying node needs (a re-spend's mandatory carried
    // witness self-verifies against that root, no stored set consulted). A node that will PRODUCE rebuilds its
    // working DA tree from the replicated #27-DAS nullifier stream (`Node::rebuild_nullifier_tree`, verified: the
    // rebuilt root must equal the persisted acc root), exactly as it rebuilds the note set — never persisted.
    /// v21: IMT RETIRED — the count of APPLIED nullifier BLOCKS, replacing the retired indexed-Merkle
    /// `nullifier_acc` (root+count). The spend authority is now `sparse_acc_root` below, and the SPARSE
    /// accumulator is COUNT-FREE by construction, so the only count a node still needs is this one: the DA-nf
    /// store keys off "which block". A fixed 8 bytes at every height — never a per-item store.
    #[serde(default)]
    pub nf_blocks: u64,
    /// v22: how many nullifiers this chain has actually SETTLED. ⛔ This used to be derived as
    /// `nf_blocks * cover::BLOCK_FIXED_NULLIFIER_COUNT` because every block applied exactly the 256-wide cover.
    /// With that cover RETIRED (2026-08-10) a block settles a variable count, so the product reports 256x the
    /// truth — and `nullifier_count()` is compared ACROSS NODES for agreement, where a wrong-but-equal value
    /// hides a real divergence instead of surfacing it.
    /// Persisted because it must survive a RESTART: derived-and-not-stored is exactly how the last count
    /// silently rebooted to zero while the records it indexed were still on disk.
    #[serde(default)]
    pub nf_leaves: u64,
    /// v20: SPARSE CUTOVER — the O(1) SPARSE nullifier-accumulator ROOT, the value the block HEADER commits
    /// (`Node::nullifier_root`). Position = the nullifier itself, so the tree is COUNT-FREE and this single root is
    /// the whole spend authority: a fixed 32 bytes at EVERY height, at any occupancy, forever (no-growth by
    /// construction). Persisting it is what lets a restarted node RESUME the consensus accumulator rather than
    /// reboot it at genesis — UNBOUNDED + NO AGE-OUT: a nullifier spent at any past height stays spent across
    /// restarts forever; nothing is ever evicted, expired, or windowed out.
    #[serde(default)]
    pub sparse_acc_root: [u8; 32],
    /// Ask 2 idle-privacy closure: the CONFIDENTIAL real-spend-blob accumulator, so a RESTARTED node resumes the
    /// per-block decoy stream in lockstep. `serde(default)` keeps pre-closure snapshots loadable (resume from the
    /// genesis accumulator seed).
    /// What this node keeps to prove its chain to a joiner (`crate::join_proof`).
    #[serde(default)]
    pub join: crate::join_proof::JoinStateV76<BlockHeaderV76>,
    pub nf_cover_conf_acc: [u8; 32],
    /// ⭐⭐⭐ THE DSOL TOKEN REGISTRY — count and peaks, the accumulator's ENTIRE state.
    ///
    /// ⛔ A REGISTRY THAT DOES NOT SURVIVE A RESTART IS A REGISTRY THAT FORKS. The root is consensus-visible:
    /// a wallet folds a membership path against it, and the mint gate refuses any asset it cannot find. A node
    /// that came back with an EMPTY registry would disagree with every peer about which assets exist and would
    /// refuse every honest mint until it was repopulated — which is the restart class this tree has paid for
    /// repeatedly, in a new layer.
    ///
    /// `serde(default)` keeps pre-registry snapshots loadable: they resume at an empty registry, which is what
    /// they had.
    /// O1-FOOTPRINT-REVIEWED: bounded by usdmd_node::dsol::MMR_MAX_PEAKS — one peak per set bit of a u128
    /// count, so this is at most ~128 entries at ANY number of registered assets.
    #[serde(default)]
    pub dsol_registry_peaks: Vec<(u32, [u8; 32])>,
    /// The registry's append count, beside the peaks it must describe.
    #[serde(default)]
    pub dsol_registry_count: u128,
    /// The bidirectional peg reserve ledger (positions / reserve / minted / burned nullifiers), in its pre-Solstice layout.
    pub peg: crate::peg::PegLedgerV76,
    /// The HF44 L2 settlement state root.
    pub l2_state_root: [u8; 32],
    /// v10: the GOVERNANCE-ACTIVE consensus parameters ([`crate::params::ChainParams`]) — block spacing, VDF
    /// heartbeat length, DAG width, economic bands, etc. Persisting them is what lets an on-chain governance
    /// retune survive a restart: the node resumes the CHAIN's active params (genesis default + governance
    /// history), never silently reverting to the code default. Without this, a governance change would be lost
    /// on reboot and a param would effectively require a redeploy/re-genesis to change — the exact thing the
    /// freely-tunable mandate forbids. (Schema bumped to 10, so a pre-v10 snapshot is cleanly rejected and the
    /// node fresh-syncs rather than misreading a missing field.)
    pub params: crate::params::ChainParams,

    /// ⛔⛔⛔ v29 — THE CHAIN THIS CHECKPOINT BELONGS TO: the GENESIS BLOCK ID under the rules the WRITER
    /// was running — the anti-chain-split guard the snapshot never actually had.
    ///
    /// `genesis_commit` above cannot see a consensus fork: it holds the per-NETWORK prefix ("MUSD-N…"),
    /// an INPUT to genesis derivation, byte-identical on both sides of any hashing change. This field is
    /// the OUTPUT — the id that moves whenever consensus hashing moves. MEASURED 2026-08-26: the in-tree
    /// `amm_set_root` preimage binding moved every block id while `genesis_commit` stayed identical, and
    /// with the frozen door repaired such files decoded cleanly — the exact moment a cross-fork tip
    /// would have resumed silently. (That binding was retired at source the same day, un-deployed, so
    /// TODAY the zero/legacy case below is resumable; the field exists for the NEXT fork.)
    ///
    /// Restore semantics (`Node::restore_snapshot`): all-zero = a pre-v29 file — no deployed binary ever
    /// changed the id rules, so it RESUMES (refusing would orphan custody) and the next save stamps it;
    /// non-zero mismatch = a genuinely foreign chain — REFUSED loudly, naming both ids.
    ///
    /// cons: none. SIZE = 32 B once per snapshot at every height (+0.00013% on the live origin fixture).
    /// TIME = one 32-byte compare at restore, once per process start. Both f(fixed constants), never
    /// f(history): the value is the genesis id the node already holds in `dag().genesis()`, read O(1).
    #[serde(default)]
    pub chain_id: [u8; 32],
    /// v31: the last selected-chain block whose merge set the canonical record fold has folded (None
    /// before the first fold). The fold resumes from here; everything above it re-derives from the DAG.
    #[serde(default)]
    pub fold_chain_tip: Option<[u8; 32]>,
    /// ⭐ THE FOLD CURSOR'S OWN RECORD POSITION.
    ///
    /// BORROWED-FROM: Zcash's anchor + tree-size model (github.com/zcash/zcash) — you resume from a root
    /// AND the size that produced it, so the next insertion's index is a fact, not an inference. The bundle
    /// carries the same value for a jump (`SyncBundle::anchor_ordinal`); this is the restart's half.
    ///
    /// `circulating_records` carries ordinals only for records with live notes, and a fold cursor is usually
    /// an idle (cover-only) block — so after a restart the cursor typically had NO row and the fold had to
    /// infer where it stood. MEASURED 2026-09-04: every inference (a counter, the leaf count) put one party
    /// exactly one ordinal above the other on the runtime backend. `serde(default)` keeps old snapshots
    /// loading (0 = "unknown", the old inference path).
    #[serde(default)]
    pub fold_chain_ordinal: u64,
    /// v31: the nf-unspent chain accumulator (`A_tip`, the node's `nullifier_root()`). MEASURED 2026-09-03:
    /// it was never persisted, so a resumed node's double-spend accumulator restarted from the genesis value
    /// and only a DSYNC adopt could repair it — the certified spent-state must survive a restart on its own.
    #[serde(default)]
    pub nf_unspent_acc: crate::spend_frontier::Digest4,
    /// v31: the fold carry (window headers below the fold root, folded parents, unfolded blocks with blue
    /// data) — re-grafted on resume so the DAG reaches the tip and the canonical fold continues. Bounded by
    /// fixed constants (see `crate::sync::FoldCarry`).
    #[serde(default)]
    pub fold_carry: FoldCarryV76,
    /// ⭐⭐⭐ v33 — THE PROVEN-SERVED READINESS WATERMARK: `Node::sidecar_cursor`, "one past the highest
    /// record position whose unspent-set sidecars this node has proven held/served". Persisted because
    /// NO local re-derivation is sound: the restored SPINE proves the span is CERTIFIED, never that this
    /// node held or served its rows — a #29 DSYNC jump moves the spine in O(1) with zero rows, the
    /// snapshot persists it verbatim, and a resume that advanced the cursor to the spine's top CANCELLED
    /// the jumped node's whole sidecar debt (red pin `a_restart_of_a_jumped_node_must_not_cancel_its_
    /// sidecar_debt`, MEASURED 2026-09-06: 40 rowless certified positions, verdict 32, backlog 0,
    /// cursor 41). The cursor is the live node's own honest ledger of that debt, so it rides the
    /// checkpoint like every other accumulator.
    /// RESTORE CLAMPS IT TO EVIDENCE (`Node::restore_snapshot`): never above certified+1 — within one
    /// honest save the pair is consistent by construction, so the clamp only ever bites a corrupt or
    /// forged field; the snapshot is LOCAL cache and state is a function of the chain. 0 = legacy
    /// (a pre-v33 file): resume starts at the retention floor and walks contiguous held-row evidence,
    /// never the spine.
    /// cons: none — ONE fixed-width u64 (8 bytes) per snapshot at every height, not a per-item write:
    /// 8 B × 1 snapshot = 8 B total forever, f(fixed constants), no term in height/blocks/notes/age.
    #[serde(default)]
    pub sidecar_cursor: u64,
    /// ⛔ D-45 (2026-09-11) — THE LETTER ACCUMULATOR RIDES THE CHECKPOINT. `letter_acc` is a commutative
    /// per-block sum every accepted block advances (`Node::apply_letter_set`) and every sync bundle mirrors,
    /// yet it was never persisted: a resumed node restarted it at the genesis seed and re-folded only the
    /// blocks its delta replay re-applied, so it held a value no chain derives. MEASURED (fuzz lane,
    /// 1-minimal `Receive(0) · Restart(0)`; 11 of 22 catalogue schedules): "party 0's letter accumulator
    /// is [c1,aa,0f,a6] where a node fed ONLY the blocks derives [ad,dd,a9,1b]". Same v31 reason as
    /// `nf_unspent_acc` one field up. `serde(default)` = zero = legacy file: the genesis seed, as before.
    /// cons: none — 32 + 8 fixed bytes per snapshot, no term in height.
    #[serde(default)]
    pub letter_acc: [u8; 32],
    /// v41 (G1f, lane a 2026-10-23) — THE RUNNING WHOLE-CHAIN CERTIFICATE this node holds, as the one wire encoding a sync
    /// bundle carries it (`WholeChainCertWire::from_proof(chain_cert.finalize())`); `None` before the first step. The restore
    /// door installs it ONLY through `WholeChainCert::inherit` — the same verify a DSYNC adopter runs on a served bundle (the
    /// step at the release door, its io block against the four public values) — so a file cannot hand a node a certificate
    /// it could not have been served (Bitcoin chainstate shape: trusted because checked, never because it is ours). A
    /// certificate that does not verify installs nothing: the construction certificate stands and the next bundle build
    /// steps from the genesis step, exactly as a node that never stepped. O1-FOOTPRINT-REVIEWED: ONE step bounded by
    /// `certificate_door::CERT_BYTES_MAX` (377,393 B measured at T = 2^15), replaced in place per checkpoint, never a per-block store.
    /// The cursor (`Node::certified_blue_work`, the `blue_work` the certificate last certified) is NOT a field: it is
    /// derived from the restored proof's public `work`, the one value the adopt gate binds to a bundle's declared
    /// `blue_work` (`sync.rs`: `cert.work != bundle.blue_work` is refused), so for every honest node cursor == proven work
    /// by induction from `(0, 0)`. A plain cursor field would have been the only forgeable value in the pair.
    pub chain_cert: Option<crate::sync::WholeChainCertWire>,
    /// v42 (G1e-ii, lane a 2026-10-23) — THE MEMBERSHIP-STEP INDEX this node holds: `(ordinal, accumulator standing after
    /// that record folded)`, sorted by ordinal — exactly `Node::da_macc_fwd_mem` (its inverse `da_macc_rev_mem` is rebuilt
    /// from it). "`None` is the whole soundness statement" of `da_ordinal_at_membership_acc`: an accumulator this chain
    /// never reached is forged — and until v42 every restart made EVERY pre-restart accumulator read forged, because the
    /// index died with the process while the records it indexes persisted (`da_membership_acc_at_ordinal`'s own doc names
    /// the measured class: `folds=1 records=176`, every send refused). Bitcoin chainstate shape: the retained state is
    /// persisted as held, never re-derived at boot. THE DOOR (`Node::restore_snapshot`): the entry at the highest ordinal
    /// must equal `membership_acc` (the served-prefix accumulator this same file carries, which the frontier restore
    /// trusts) — an index that does not stand on the frontier it claims installs nothing, with `da_macc_first` and
    /// `da_leaf_starts`, and the node resumes exactly as it did before v42. O1-FOOTPRINT-REVIEWED: the SAME bound the live
    /// map obeys (`prune_cold_ordinal_rows` drops the entry with its cold row; `evict_ordinals_from` with a rewind), 72 B per
    /// retained ordinal — no new axis, the RAM map mirrored to disk. cons: ≈ 72 B × retained ordinals per checkpoint.
    /// ⛔ v51 FIXED WIDTH (G3, lane a 2026-10-23): the limbs are unreduced sums that grow ~1.06e9 per record, so as postcard
    /// varints every entry widened one byte per limb at each 7-bit boundary — the operator-disk pin's 8.00 B/block between
    /// h=4396 and h=4696 was the 2^42 crossing (oldest 300 entries 15,000 B, newest 17,400 B; g3-fields-7-20261023.log).
    /// Written as `[u8; 8]` ordinal + 8 × `[u8; 8]` limbs, every entry is exactly the 72 B this doc always claimed, at
    /// every height. cons: 4,096 × 72 = 294,912 B per checkpoint, constant — 87,963 B more than the varint form at h=4,396
    /// (206,949 B, g3-verify-1-20261023-node.log), ≈ 49 KB less once limbs reach the full 10-byte varint (≈ 344 KB).
    #[serde(default, with = "macc_steps_fixed")]
    pub da_macc_steps: Vec<(u64, crate::spend_frontier::Digest4)>,
    /// v42 — `(first ordinal this node folded, the accumulator it started from)`: `Node::da_macc_first`, the one value a node
    /// that began folding at a base (not genesis) needs to prove its first record (its field doc). Installed behind the same door.
    #[serde(default)]
    pub da_macc_first: Option<(u64, crate::spend_frontier::Digest4)>,
    /// v42 — `(record address, the leaf offset its notes occupy)`: `Node::da_leafstart_mem`, sorted by address. A copath is
    /// built at the leaf offset (`per_ordinal_coordinates_for_audit`: a record filed at another offset is a payment that
    /// settles and stays unspendable). Bounded by the retained rows, like `circulating_records`. Installed behind the same door.
    #[serde(default)]
    pub da_leaf_starts: Vec<(u64, u64)>,
    /// v43 (G1e-iv) — THE SPINE'S REWIND RING `Node::spine_recent_frontiers`: `(fold ordinal, the frontier through it, its
    /// membership accumulator)`, oldest first, ≤ `REWIND_RETAIN` (2 × `SPINE_RING_LEN`, §POLES spec 5) entries. A restarted node could rewind only to its resume
    /// point (`fold_checkpoint`) while its live peer rewinds up to 64 fold steps (restart census: 14 281 → 2 B / 8 681 → 2 B).
    /// Installed only when the ring's newest entry IS the frontier this file carries (same ordinal, root and leaf count),
    /// ascending, within the ring bound; else nothing installs and the node resumes exactly as before v43.
    /// cons: ≤ 128 × (one frontier ≈ ≤ 64 digests + one accumulator) ≈ 260 KB per checkpoint, constant in height.
    /// v50 (G2a): the 4th element is `root_history` through that ordinal (one anchor per record) — the anchor spine rewinds
    /// with the frontier. cons: + ≤ 2 KB per entry, ≤ 128 KB per checkpoint, constant in height.
    #[serde(default)]
    pub spine_frontiers: Vec<(u64, PoseidonSpendFrontier, Option<crate::spend_frontier::Digest4>, PoseidonSpendFrontier)>,
    /// v44 (G1g-iii, lane a 2026-10-23) — THE CERTIFIED ANCHOR TRIPLE AS THE LIVE PROCESS HELD IT: `(anchor block, its blue
    /// score, certified_prefix_len)` = `Node::certified_anchor` / `certified_anchor_score` / `certified_prefix_len`. Until
    /// v44 the resume DERIVED them (anchor = `fold_chain_tip`, score from the DAG, prefix = spine top + 1) while the live
    /// process held `None` / 0 / its own count (restart census g1gii-restart-census-20261023.log: 4 → 25 B, 1 → 2 B,
    /// 1 → 2 B on both nodes), so a restart moved the fork floor (`can_refold_from`, the reorg's `at_anchor`), the near-past
    /// walk floors and the bundle's anchor. Ethereum STF: the restart restores what the process held. `None` = a pre-v44
    /// file, for which the derivation stands; the C4 cap (a prefix the restored spine cannot back resumes stale, never as
    /// truth) applies to both. cons: 1 + 33 + 8 + 8 = 50 B per checkpoint, constant in height.
    #[serde(default)]
    pub certified_anchor_row: Option<(Option<[u8; 32]>, u64, u64)>,
    /// v45 (G1g-v, lane a 2026-10-23): THE FOLD ANCHOR'S WHOLE BODY as the live process holds it (`Node::anchor_block_full`:
    /// its sets, transitions, note commitments and witness — what `build_sync_bundle` serves as the anchor once the window
    /// has pruned it). Until v45 the restore installed `tip_block` — the header + tx-id SHELL, every set empty — in that
    /// slot: the same id under a different wire digest (restart census g1giv-restart-census-20261023.log: anchor_block_full
    /// 97 → 97 B on both nodes), so a restarted node whose window had pruned its anchor served a bundle whose anchor carried
    /// none of the sets its header commits to. Installed only when its id is the restored tip's and it carries its witness;
    /// `None` = the live process held no whole body (or a pre-v45 file). cons: one block body per checkpoint, bounded by
    /// the block size cap — constant in height.
    #[serde(default)]
    pub anchor_body: Option<BlockV76>,
    /// v46 (T2 real lane, lane b 2026-10-23) — THE RESTING BOOK as the live process held it: every order's `OrderWire`
    /// encoding (`OrderBook::reflood_page` over the whole book — the bytes the book already gossips). Until v46 the book was
    /// RAM-only: a resting order is a chain object (`Class::OrderPost`) applied only at block-apply, so a restart whose
    /// resume replayed no post block came back with an empty book on every node at once (the whole-mesh leg restart of the
    /// real journey). Restored only through `Node::post_order` at the restored tip height — the one door the RPC, gossip and
    /// carried lanes share (maker-half verify, payout-note bind, membership-bind shape, grid, expiry, duplicate, MakerSpent),
    /// so an expired, spent or forged entry installs nothing. cons: ≈ one wire per held order per checkpoint (measured by
    /// the pin), bounded by the book's own bound (LEVEL_SLOTS per (pair, level), drained by expiry) — never f(height); one
    /// maker-half verify per held order at boot.
    #[serde(default)]
    pub resting_orders: Vec<Vec<u8>>,
    /// v47 (G1d, lane a 2026-10-23) — `Node::fold_checkpoint` as the live process held it: the rewind base a certified adopt
    /// set (`None` on a node that never adopted — it rewinds from its own per-ordinal roots). Installed only when its shape is
    /// consistent (`frontier.count() == k · BLOCK_FIXED_NOTE_COUNT`, `k` ≤ the restored fold ordinal); else `None`.
    /// cons: one frontier (≤ 64 digests ≈ 2 KB) per checkpoint when set, 1 B when not — constant in height.
    /// v50 (G2a): the third element is `root_history` at `k` (k anchors), installed only when `count == k`.
    #[serde(default)]
    pub fold_checkpoint: Option<(u64, PoseidonSpendFrontier, PoseidonSpendFrontier)>,
    /// v47 (G1d) — `Node::synced` as held: the state a certified adopt installed, `None` on a node that adopted nothing. Its
    /// production readers are the diagnostics (`spine_state`, `/status` `jumped`), so a resumed node no longer reports a jump
    /// it never made. cons: one `SyncStateV76` (≈ 18 KB measured) per checkpoint of a node that adopted, 1 B otherwise.
    #[serde(default)]
    pub synced: Option<SyncStateV76>,
    /// v47 (G1d) — `Node::folded_floor` as held, sorted: the adopted anchor and its certified past. Installed only for ids
    /// the restored DAG holds (a forged id is dropped). cons: 32 B per floor block, bounded by the DAG's constant span.
    #[serde(default)]
    pub folded_floor: Vec<crate::block::BlockId>,
    /// v47 (G1d) — `Node::da_sample_pending` as held: `(record address, the root it is checked against, the pieces already
    /// proved, when the last asks went out)`. A probe begins only at the graft of a block whose record bytes are absent, so
    /// one in flight at a restart was never re-begun (restart census: 180 B → 2 B on node 1). Re-entered through
    /// `begin_da_sample` (v49: the carried plan replaces the fresh draw when well-formed) only when the restored DAG
    /// holds the record's block with THAT `output_notes_root` and the bytes are still absent; a forged root installs nothing.
    /// cons: ≤ DA_SAMPLE_PENDING_MAX × (≈ 56 B + 8 B per proved piece) per checkpoint — bounded, never f(height).
    /// v49 (G1-DA): the tuple carries the PLAN after the root — `(address, root, plan, proved, asked_at)` — because the
    /// sampling secret folds the per-process `miner_seed`, so a re-derived plan was a fresh draw that dropped every proved
    /// piece. Installed only when well-formed (`Node::da_plan_is_wellformed`). cons: + 8 B per planned piece (≤ 16).
    #[serde(default)]
    pub da_samples: Vec<(u64, crate::hash::Hash32, Vec<u64>, Vec<u64>, u64)>,
    /// v52 (G2g-r2d, lane b) — the DSYNC body catch-up as held (`None` on a node that never adopted). Re-installed through
    /// `Node::restore_body_catchup` (shape-checked; an OPEN span re-opens at its origin). cons: ≈ 6 KB per checkpoint while
    /// set, 1 B otherwise — three O(DEPTH) frontiers, constant in height.
    #[serde(default)]
    pub body_catchup: Option<BodyCatchupCarry>,
    /// v52 (G2g-r2d, lane b) — `Node::da_ladder_mem` as held `(span index, blob, adopted)`: the roots a joiner's roots-run door
    /// wrote into its live span were RAM-only. Re-verified rung to rung at boot (`Node::restore_ladder_spans`); a blob that
    /// does not fold onto the node's own accumulators installs nothing. cons: ≤ 128 KB per held span (the release keep set).
    #[serde(default)]
    pub ladder_spans: Vec<(u64, Vec<u8>, bool)>,
    /// v53 (G1, lane b) — the live DAG's span over the block window `(floor, off-DAG ids at or above it)`
    /// (`Node::dag_window_span`): the restore re-installed EVERY window entry its DAG lacked, so a joiner's fold-span bodies of
    /// the adopted past entered the restored DAG (joiner restart census: relay 321 → 588 blocks). `None` = a pre-v53 file.
    /// cons: 8 B + 32 B per listed id (0 on a node that never adopted), constant in height.
    #[serde(default)]
    pub dag_window_span: Option<(u64, Vec<[u8; 32]>)>,
    /// v55/v56 (§BR-3 17.3/17.6) — each id's SEAT WORDS: its DELEGATED weight (inside `bonded_validators` while seated), so a
    /// restarted node keeps the seat's own locked weight apart from its delegations (the re-bond rule) and bounds an
    /// undelegation; and its own-weight bonders' yield (the index it last settled at, the accrual not yet claimed).
    /// cons: 81 B per id with a delegation or unclaimed yield, bounded by ids that once held a floor-bonded seat.
    #[serde(default)]
    pub seat_words: Vec<crate::validator::SeatWords>,
    /// v63 — the saved rows that are PROVISIONAL (`da_mem` provenance `false`: bytes a peer paged in that this node never
    /// bound to the chain). Every other saved row restores chain-bound, as before. cons: 8 B per provisional row, bounded by
    /// the rows `da_mem` already holds (a subset of `circulating_records`).
    #[serde(default)]
    pub provisional_records: Vec<u64>,
    /// v63 — the ordinal rows of REAL records whose bytes this node does not hold (a joiner's record lane filed the row; the
    /// bytes are still wanted), as `(record, ordinal)`. `circulating_records` carries a byteless row only when the block's
    /// header proves it idle (a seed row is regenerated from it), so these were dropped and a restart re-wanted rows the
    /// process held (launch-tail restart census, node 2 at 1,800 s: 14 uncarried rows before = the 14 ordinals 661–674 lost
    /// and re-wanted after). Restored as coordinates only — no bytes, no seed row (nothing is fabricated: the bytes stay
    /// wanted by id exactly as before the restart). cons: 16 B per such row, bounded by `da_ord_mem`'s own pruning.
    #[serde(default)]
    pub coordinate_rows: Vec<(u64, u64)>,
    /// v64 — the DAG blocks the live process holds that no other field of the checkpoint brings back (`Node::dag_shells`): not
    /// the anchor or genesis, not carried (`fold_carry`'s unfolded or ancestors), not a block-window entry the restore
    /// re-installs — a joiner's adopted-past shells and the blocks its fold walked below the anchor. As header shells
    /// `(shell, blue_work, blue_score, selected_parent)`, re-entered by `Node::install_block_window_span` before its relink;
    /// `folded_floor` (held, v47) re-marks the floor ones. MEASURED (launch tail, reinstalled joiner at 1,800 s): ~15 blocks
    /// 170–283 scores below the anchor dropped, the restart census's `relay` and `folded_floor` rows. cons: one header + tx
    /// ids per such block, bounded by the DAG's own prune span (`keep_depth` + slack); 0 on a node whose window covers its DAG.
    #[serde(default)]
    pub dag_shells: Vec<(BlockV76, u128, u64, Option<[u8; 32]>)>,
    /// v64 — the OLI locator tags of held rows whose block the window does not hold (`Node::unwindowed_tag_rows`): a joiner's
    /// peer-paged rows (`adopt_ledger_sidecars`) have no window body for `restore_tags_from_block_window` to re-derive them
    /// from, so a restart lost them (tail replica census `da_tags_mem` 25.7M/22.3M, restart −929 rows). Restored beside the
    /// rows they locate, first write wins per slot. cons: 17 B per tag of such a row, bounded by `da_tags_mem`'s own pruning
    /// with its rows; 0 on a node whose window holds every record's block.
    #[serde(default)]
    pub unwindowed_tags: Vec<(u64, Vec<(u8, [u8; crate::oli::K_BYTES])>)>,
    /// v65 — the held blocks the live DAG had NOT linked to a selected parent (`Dag::unlinked_ids`): the restore's relink leaves
    /// them unlinked, as held. cons: 32 B per such block (a handful — adopt anchors and blocks awaiting a parent).
    #[serde(default)]
    pub dag_unlinked: Vec<[u8; 32]>,
    /// v66 (T3/T2) — the custody KEY TABLE (`ValidatorSet::seated_kem_eks`: every registered seat's encapsulation key, sorted).
    /// Before v66 a restart rebuilt the table EMPTY (no field carried it) and only seats registered after the checkpoint came
    /// back, so a node restarted while a seat held only membership sealed nothing to it once it bonded SAT custody (MEASURED
    /// c39/c40-stake-restart.log: "the reward leg is sealed to 0 of 0 bonded custodian key(s)"). cons: ≤ 1,184 B per seat,
    /// bounded by PEG_ATTEST_SEALED_MAX (256).
    #[serde(default)]
    pub validator_kem_eks: Vec<([u8; 32], Vec<u8>)>,
    /// v67 (SAFE AT SCALE) — each bonded custodian's custody SEAT (`ValidatorSet::custody_seats`, sorted by id): the lowest
    /// free number when its bond was admitted, kept until it leaves. A restart reads its custody vaults from these, so a
    /// resumed node sits every custodian in the vault a node that never stopped does. cons: 40 B per bonded custodian.
    #[serde(default)]
    pub custody_seat_numbers: Vec<([u8; 32], u64)>,
    /// IonSwap pools — this node's own CACHE of the contract-state tree's leaves and of the pools' rows (the chain keeps
    /// only a root of them), WITH ITS UNDO LOG, so a restart resumes with it and follows a fold rewind as if it had not
    /// restarted. NOT chain state: at boot it is installed only if it IS the tree under the restored ledger's own root
    /// and every row is its pool's leaf (`IonCache::install_file`); anything else is dropped whole. `None` from a node
    /// whose cache was not the chain's when it checkpointed. cons: about 64 B a contract and 0.8 KB a pool in this node's own checkpoint (one row a token, and a
    /// token's creation is paid for).
    #[serde(default)]
    pub ion_cache: Option<crate::node::objects::ion_pool::IonCacheFile>,
}

/// ⭐⭐ SH5c — one pre-Solstice layout carried into the Solstice release's: every field the old layout holds is kept (a frozen
/// type converted the same way), every field the Solstice release added takes its default (no participation yet, no refused
/// record, no Solstice body or header field on a block the old rules made). Read once, at the handoff height.
pub trait Up {
    type New;
    fn up(self) -> Self::New;
}

impl From<BlockHeaderV76> for crate::block::BlockHeader {
    fn from(o: BlockHeaderV76) -> Self {
        o.up()
    }
}

impl Up for BlockHeaderV76 {
    type New = crate::block::BlockHeader;
    #[allow(clippy::too_many_lines)]
    fn up(self) -> crate::block::BlockHeader {
        let old = self;
        crate::block::BlockHeader {
            version: old.version,
            parents: old.parents,
            timestamp: old.timestamp,
            nonce: old.nonce,
            work: old.work,
            pow_bind: old.pow_bind,
            tx_merkle_root: old.tx_merkle_root,
            frontier_root: old.frontier_root,
            nullifier_root: old.nullifier_root,
            sparse_root: old.sparse_root,
            chain_acc: old.chain_acc,
            miner_commitment: old.miner_commitment,
            account_root: old.account_root,
            output_notes_root: old.output_notes_root,
            note_commitments_root: old.note_commitments_root,
            nullifier_tags_root: old.nullifier_tags_root,
            oli_tags_root: old.oli_tags_root,
            account_targets_root: old.account_targets_root,
            bond_set_root: old.bond_set_root,
            dir_set_root: old.dir_set_root,
            letter_set_root: old.letter_set_root,
            tag_evidence_root: old.tag_evidence_root,
            level_root: old.level_root,
            fold_ordinal: old.fold_ordinal,
            fold_commit: old.fold_commit,
            band_ordinal: old.band_ordinal,
            band_commit: old.band_commit,
            credit_set_root: old.credit_set_root,
            transitions_root: old.transitions_root,
            cover_seed_commit: old.cover_seed_commit,
            member_ring_commit: old.member_ring_commit,
            solstice_root: Default::default(),
            solstice_pay: Default::default(),
            solstice_objects: Default::default(),
            solstice_ledger_bind: Default::default(),
            pair_notes_root: Default::default(),
            solstice_part_ios: Default::default(),
            solstice_part_ledger_ios: Default::default(),
            solstice_parts_root: Default::default(),
            solstice_parts: Default::default(),
            solstice_ledger_tree_io: Default::default(),
            solstice_sidecars_root: Default::default(),
            solstice_part_da_roots: Default::default(),
            solstice_part_bodies: Default::default(),
            solstice_spacing_ms: Default::default(),
            solstice_part_sidecars: Default::default(),
            solstice_part_counts: Default::default(),
            solstice_held: 0,
        }
    }
}

impl Up for BlockV76 {
    type New = crate::block::Block;
    #[allow(clippy::too_many_lines)]
    fn up(self) -> crate::block::Block {
        let old = self;
        crate::block::Block {
            header: old.header.up(),
            tx_ids: old.tx_ids,
            pow_proof: old.pow_proof,
            note_transition: old.note_transition.map(Into::into),
            cover_transition: old.cover_transition,
            member_transition: old.member_transition,
            nullifier_proof: old.nullifier_proof,
            output_notes: old.output_notes,
            cover_key: old.cover_key,
            wide_objects: old.wide_objects,
            tx_bodies: old.tx_bodies,
            agg_tables: old.agg_tables,
            solstice_object_items: Default::default(),
            solstice_payouts: Default::default(),
            pair_notes: Default::default(),
            solstice_ledgers: Default::default(),
            note_commitments: old.note_commitments,
            oli_tags: old.oli_tags,
            account_targets: old.account_targets,
            bond_set: old.bond_set,
            credit_set: old.credit_set,
            dir_set: old.dir_set,
            letter_set: old.letter_set,
            tag_evidence: old.tag_evidence,
            da_bundle: Default::default(),
            held_parts: Default::default(),
            part_paths: Default::default(),
            part_ties: Default::default(),
            da_fronts: Default::default(),
        }
    }
}

impl Up for NullifierSnapshotV76 {
    type New = crate::sync::NullifierSnapshot;
    #[allow(clippy::too_many_lines)]
    fn up(self) -> crate::sync::NullifierSnapshot {
        let old = self;
        crate::sync::NullifierSnapshot {
            root: old.root,
            count: old.count,
            nf_cover_conf_acc: old.nf_cover_conf_acc,
            sparse_root: old.sparse_root,
            band: old.band,
            band_next_ordinal: old.band_next_ordinal,
            band_awaiting: old.band_awaiting,
            dsol_registry_peaks: old.dsol_registry_peaks,
            dsol_registry_count: old.dsol_registry_count,
            nf_unspent_acc: old.nf_unspent_acc,
            membership_tip: old.membership_tip,
            bonded_validators: old.bonded_validators,
            finality_validators: old.finality_validators,
            custody_seat_active_from: old.custody_seat_active_from,
            finality_seat_active_from: old.finality_seat_active_from,
            departed_custody_seats: old.departed_custody_seats,
            departed_finality_seats: old.departed_finality_seats,
            finality_voted_epochs: Default::default(),
            seat_words: old.seat_words,
            slashed_validators: old.slashed_validators,
            slashed_bond_burned: old.slashed_bond_burned,
            validator_bond_commit: old.validator_bond_commit,
            validator_custody: old.validator_custody,
            validator_kem_eks: old.validator_kem_eks,
            validator_vote_keys: Vec::new(), // v78 (RL1): a v76 file holds no vote keys
            custody_seat_numbers: old.custody_seat_numbers,
            peg_reserve_commit: old.peg_reserve_commit,
            peg_minted_commit: old.peg_minted_commit,
            peg_reserve_hwm_commit: old.peg_reserve_hwm_commit,
            applied_one_time_ids: old.applied_one_time_ids,
            peg_ratio_bps: old.peg_ratio_bps,
            peg_redeem_floor_bps: old.peg_redeem_floor_bps,
            peg_yield_rate_bps: old.peg_yield_rate_bps,
            peg_price_marks: old.peg_price_marks,
            bond_heights: old.bond_heights,
            bond_locked_notes: old.bond_locked_notes,
            unbonding: old.unbonding,
            peg_wrapped_assets: old.peg_wrapped_assets,
            peg_pools: old.peg_pools,
            peg_ion_pending: old.peg_ion_pending,
            peg_ion_usdm_held: old.peg_ion_usdm_held,
            peg_ion_pools: old.peg_ion_pools,
            letter_acc: old.letter_acc,
            dir_acc: old.dir_acc,
            peg_retention_endowment_commit: old.peg_retention_endowment_commit,
            l2_state_root: old.l2_state_root,
            root_history_peaks_hex: old.root_history_peaks_hex,
            peg_sat_issued: old.peg_sat_issued,
            peg_pendulum: old.peg_pendulum,
            peg_br: old.peg_br.into(),
            nf_fold_base_words: old.nf_fold_base_words,
            nf_fold_span: old.nf_fold_span,
            canon: old.canon.into(),
            canon_shards: Default::default(),
            succinct: Default::default(),
            pre_solstice_end: None, // the migrating boot keeps it beside the snapshot (`.bridgeend`); the next export vouches it
            carried: Vec::new(),
        }
    }
}

impl Up for SyncStateV76 {
    type New = crate::sync::SyncState;
    #[allow(clippy::too_many_lines)]
    fn up(self) -> crate::sync::SyncState {
        let old = self;
        crate::sync::SyncState {
            proven_work: old.proven_work,
            tip: old.tip,
            blue_score: old.blue_score,
            frontier_root: old.frontier_root,
            height: old.height,
            nullifier_root: old.nullifier_root,
            nullifier_count: old.nullifier_count,
            sparse_root: old.sparse_root,
            band: old.band,
            band_next_ordinal: old.band_next_ordinal,
            band_awaiting: old.band_awaiting,
            dsol_registry_peaks: old.dsol_registry_peaks,
            dsol_registry_count: old.dsol_registry_count,
            nf_cover_conf_acc: old.nf_cover_conf_acc,
            genesis_commit: old.genesis_commit,
            nf_unspent_acc: old.nf_unspent_acc,
            membership_tip: old.membership_tip,
            bonded_validators: old.bonded_validators,
            finality_validators: old.finality_validators,
            custody_seat_active_from: old.custody_seat_active_from,
            finality_seat_active_from: old.finality_seat_active_from,
            departed_custody_seats: old.departed_custody_seats,
            departed_finality_seats: old.departed_finality_seats,
            finality_voted_epochs: Default::default(),
            seat_words: old.seat_words,
            slashed_validators: old.slashed_validators,
            slashed_bond_burned: old.slashed_bond_burned,
            validator_bond_commit: old.validator_bond_commit,
            validator_custody: old.validator_custody,
            validator_kem_eks: old.validator_kem_eks,
            validator_vote_keys: Vec::new(), // v78 (RL1): a v76 file holds no vote keys
            custody_seat_numbers: old.custody_seat_numbers,
            peg_reserve_commit: old.peg_reserve_commit,
            peg_minted_commit: old.peg_minted_commit,
            peg_reserve_hwm_commit: old.peg_reserve_hwm_commit,
            applied_one_time_ids: old.applied_one_time_ids,
            peg_ratio_bps: old.peg_ratio_bps,
            peg_redeem_floor_bps: old.peg_redeem_floor_bps,
            peg_yield_rate_bps: old.peg_yield_rate_bps,
            peg_price_marks: old.peg_price_marks,
            bond_heights: old.bond_heights,
            bond_locked_notes: old.bond_locked_notes,
            unbonding: old.unbonding,
            peg_wrapped_assets: old.peg_wrapped_assets,
            peg_pools: old.peg_pools,
            peg_ion_pending: old.peg_ion_pending,
            peg_ion_usdm_held: old.peg_ion_usdm_held,
            peg_ion_pools: old.peg_ion_pools,
            letter_acc: old.letter_acc,
            dir_acc: old.dir_acc,
            peg_retention_endowment_commit: old.peg_retention_endowment_commit,
            l2_state_root: old.l2_state_root,
            root_history_peaks_hex: old.root_history_peaks_hex,
            peg_sat_issued: old.peg_sat_issued,
            peg_pendulum: old.peg_pendulum,
            peg_br: old.peg_br.into(),
            nf_fold_base_words: old.nf_fold_base_words,
            nf_fold_span: old.nf_fold_span,
            canon: old.canon.into(),
            canon_shards: Default::default(),
            succinct: Default::default(),
            pre_solstice_end: None, // the migrating boot keeps it beside the snapshot (`.bridgeend`); the next export vouches it
            carried: Vec::new(),
        }
    }
}

impl Up for NodeSnapshotV76 {
    type New = crate::persist::NodeSnapshot;
    #[allow(clippy::too_many_lines)]
    fn up(self) -> crate::persist::NodeSnapshot {
        let old = self;
        crate::persist::NodeSnapshot {
            schema: old.schema,
            genesis_commit: old.genesis_commit,
            tip_block: old.tip_block.up(),
            blue_work: old.blue_work,
            blue_score: old.blue_score,
            height: old.height,
            bond_locked: old.bond_locked,
            bond_height: old.bond_height,
            bonded_validators: old.bonded_validators,
            finality_validators: old.finality_validators,
            custody_seat_active_from: old.custody_seat_active_from,
            finality_seat_active_from: old.finality_seat_active_from,
            departed_custody_seats: old.departed_custody_seats,
            departed_finality_seats: old.departed_finality_seats,
            finality_voted_epochs: Default::default(),
            slashed_validators: old.slashed_validators,
            slashed_bond_burned: old.slashed_bond_burned,
            validator_bond_commit: old.validator_bond_commit,
            validator_custody: old.validator_custody,
            spend_frontier: old.spend_frontier,
            root_history: old.root_history,
            circulating_records: old.circulating_records,
            record_cover_keys: old.record_cover_keys,
            record_refused: Default::default(),
            letter_columns: old.letter_columns,
            nf_fold_seq: old.nf_fold_seq,
            account_acc: old.account_acc,
            membership_acc: old.membership_acc,
            membership_tip_prev: old.membership_tip_prev,
            membership_tip_root: old.membership_tip_root,
            da_top: old.da_top,
            da_base: old.da_base,
            served_seq: old.served_seq,
            stake_frontier: old.stake_frontier,
            nf_blocks: old.nf_blocks,
            nf_leaves: old.nf_leaves,
            sparse_acc_root: old.sparse_acc_root,
            join: old.join.into(), // F19: the join state's block headers, 31 fields, up to Solstice's
            nf_cover_conf_acc: old.nf_cover_conf_acc,
            dsol_registry_peaks: old.dsol_registry_peaks,
            dsol_registry_count: old.dsol_registry_count,
            peg: old.peg.into(),
            l2_state_root: old.l2_state_root,
            params: old.params,
            chain_id: old.chain_id,
            fold_chain_tip: old.fold_chain_tip,
            fold_chain_ordinal: old.fold_chain_ordinal,
            nf_unspent_acc: old.nf_unspent_acc,
            fold_carry: old.fold_carry.into(),
            sidecar_cursor: old.sidecar_cursor,
            letter_acc: old.letter_acc,
            chain_cert: old.chain_cert,
            da_macc_steps: old.da_macc_steps,
            da_macc_first: old.da_macc_first,
            da_leaf_starts: old.da_leaf_starts,
            spine_frontiers: old.spine_frontiers,
            certified_anchor_row: old.certified_anchor_row,
            anchor_body: old.anchor_body.map(Up::up),
            resting_orders: old.resting_orders,
            fold_checkpoint: old.fold_checkpoint,
            synced: old.synced.map(Up::up),
            folded_floor: old.folded_floor,
            da_samples: old.da_samples,
            body_catchup: old.body_catchup,
            ladder_spans: old.ladder_spans,
            dag_window_span: old.dag_window_span,
            seat_words: old.seat_words,
            provisional_records: old.provisional_records,
            coordinate_rows: old.coordinate_rows,
            dag_shells: old.dag_shells.into_iter().map(|(b, w, s, a)| (b.up(), w, s, a)).collect(),
            unwindowed_tags: old.unwindowed_tags,
            dag_unlinked: old.dag_unlinked,
            validator_kem_eks: old.validator_kem_eks,
            validator_vote_keys: Vec::new(), // v78 (RL1): a v76 file holds no vote keys
            custody_seat_numbers: old.custody_seat_numbers,
            ion_cache: old.ion_cache,
        }
    }
}


/// ⭐⭐ SH5c — READ A PRE-SOLSTICE CHECKPOINT (schema 76, exactly as the release before Solstice 1.0 writes it) and carry it into
/// the Solstice release's layout — ONLY once that state has reached Solstice's activation height (its own deployment ledger's one
/// height rule, `active_at`: locked in, and the checkpoint's next height at or past the height lock-in decided; the old release
/// produces and folds to that height and stops there, SH5b, its ledger still LockedIn). Before it, this release has no rules to judge
/// the old blocks by, so it refuses and says what to do. `Err(why)` names the refusal; `Ok(None)` is not a v76 file.
impl NodeSnapshotV76 {
    /// The blue score of the highest block this checkpoint re-installs — the anchor tip, every DAG shell and every block the fold
    /// carry holds — the score the resumed node's `tip_height()` reads. The handoff door judges Solstice's force at this score + 1,
    /// the same coordinate the old release halted in (F20).
    #[must_use]
    pub fn resume_tip_score(&self) -> u64 {
        let shells = self.dag_shells.iter().map(|(_, _, score, _)| *score).max().unwrap_or(0);
        let carried = self
            .fold_carry
            .unfolded
            .iter()
            .chain(self.fold_carry.ancestors.iter())
            .map(|(_, _, score)| *score)
            .max()
            .unwrap_or(0);
        self.blue_score.max(shells).max(carried)
    }
}

/// CHAIN-OBJECT: the authority for every ledger move here is the chain's OWN folded deployment ledger (`active_at` on the
/// certified `peg.deployments`, A-F155): the coin ledgers and pools the Solstice rules open at activation are opened once, at
/// the handoff, exactly as a chain under this release holds them from genesis (`node/persist.rs`); nothing is read from a peer.
pub fn migrate_snapshot(bytes: &[u8]) -> Result<Option<crate::persist::NodeSnapshot>, String> {
    // A-F156 (2026-11-29): a schema-76 file this frozen layout cannot decode is a DRIFT between the frozen types and what the old
    // release wrote — the refusal names the decode error and the bytes read, never the generic "no known layout" that hid a
    // 25-vs-26-word field for a whole proof run.
    // (bytes after the snapshot are the fold-record trailer, `persist::fold_record_of`; never a drift)
    let old = match postcard::from_bytes::<NodeSnapshotV76>(bytes) {
        Ok(old) => old,
        Err(e) => {
            if schema_prefix(bytes) == 76 {
                return Err(format!(
                    "a pre-Solstice checkpoint (schema 76) that the frozen layout (`legacy_v76`) does not decode: {e} — the frozen types \
                     drifted from what the previous release wrote (S-FROZEN-LAYOUT-DRIFT); the file is kept, nothing is resumed"
                ));
            }
            return Ok(None);
        }
    };
    if old.schema != 76 {
        return Ok(None);
    }
    // ⛔ LOCK-IN-HEIGHT (A-F155, 2026-11-29): the old release stops at exactly H with its ledger LockedIn — no block past the window ever
    // folds there, so `Active` is never recorded on its side. The ONE height rule decides (`active_at`: a LockedIn deployment is in force
    // from (window + 1) × period): Solstice is in force at the height this node resumes at, the checkpoint's next. Reading `is_active`
    // here would refuse every honest handoff and tell the operator to wait for a state that cannot come.
    let window_len = crate::deployment::normal_window_len(crate::params::REWARD_EPOCH_BLOCKS_DEFAULT);
    // ⛔ TWO COORDINATE SPACES (F20, 2026-11-29; AGENTS.md §6 trap 1): the ledger counts windows in BLUE SCORE, and a node halts when
    // `tip_height() + 1` (the selected tip's blue score) reaches H. The snapshot's `height` is the selected-chain LENGTH (166 on run 7's
    // checkpoint) and its `blue_score` the fold ANCHOR's (236); the blocks above the anchor ride as shells and in the fold carry. The
    // probe on the real checkpoint: "has not reached Solstice 1.0's activation height yet" at a chain that halted at 243 = H − 1. The
    // door asks the score the node RESUMES at: the highest blue score the checkpoint holds, plus one.
    let resume_tip = old.resume_tip_score();
    if !old.peg.deployments().active_at(crate::deployment::SOLSTICE_1_0_NAME, resume_tip.saturating_add(1), window_len) {
        return Err("a pre-Solstice checkpoint (schema 76) whose chain has not reached Solstice 1.0's activation height yet: run the \
                    previous release until it stops at the Solstice height (it says so), then start this one — it carries the state across"
            .to_string());
    }
    let mut new = old.up();
    new.schema = crate::persist::SNAPSHOT_SCHEMA;
    solstice_coin_ledgers(&mut new.peg)?;
    // B3-POOL: the SAT/ETH book, open and empty beside the launch's pools (`PegLedger::open_missing_pairs`)
    new.peg.open_missing_pairs();
    Ok(Some(new))
}

/// The snapshot's leading schema varint (postcard LEB128), 0 when the bytes hold none: the one field every layout opens with.
fn schema_prefix(bytes: &[u8]) -> u32 {
    let mut schema: u32 = 0;
    for (i, b) in bytes.iter().take(5).enumerate() {
        schema |= u32::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            break;
        }
    }
    schema
}

/// ⭐ B3-ROW — THE COIN LEDGERS THE SOLSTICE RELEASE ADDS, at the handoff: a chain that launched its coin ledgers (Bitcoin's is
/// registered) gains Ether's, one for one, empty, exactly as a chain that starts under this release holds it from its first block
/// (`node/persist.rs`: every `peg::COIN_LEDGERS` id at genesis). A chain that never launched its pools gains none, as before. One
/// ledger map entry, no layout change. A state that already holds id `COIN_ETH_ASSET_ID` at another ratio used that id for
/// something else, and is refused with the operator's instruction rather than merged into Ether's ledger.
fn solstice_coin_ledgers(peg: &mut crate::peg::PegLedger) -> Result<(), String> {
    use crate::peg::{COIN_BTC_ASSET_ID, COIN_ETH_ASSET_ID, COIN_RATIO_BPS};
    if peg.ledger_ratio_bps(COIN_BTC_ASSET_ID).is_none() {
        return Ok(());
    }
    match peg.ledger_ratio_bps(COIN_ETH_ASSET_ID) {
        None => {
            peg.register_wrapped_asset(COIN_ETH_ASSET_ID, COIN_RATIO_BPS);
            Ok(())
        }
        Some(r) if r == COIN_RATIO_BPS => Ok(()),
        Some(r) => Err(format!(
            "this chain's state holds a ledger at id {COIN_ETH_ASSET_ID} (ratio {r} bps) that is not Ether's coin ledger; the Solstice \
             release will not merge it into Ether's — report it, and keep the previous release running"
        )),
    }
}

/// ⭐⭐ SH5c (2026-11-29) — main's `CanonState` exactly as the release before Solstice writes it. Solstice added `k` (the shard-count
/// ring, SC2) and `shards_digest` (SC3b); postcard is positional, so the shared type could not decode one real schema-76 checkpoint
/// (the upgrade rehearsal's handoff, run 6: "a snapshot that matches NO known layout"). Found by comparing every type reachable from
/// `NodeSnapshotV76` between main and this tree, field by field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonStateV76 {
    pub index: u64,
    pub c: [u8; 32],
    pub window: [u8; 32],
    pub seqs: (u64, u64, u64),
}

impl From<CanonStateV76> for crate::canon_chain::CanonState {
    /// The handoff ring names the epoch the chain is IN and the two after it at one shard each (`k` = 1, the only width the
    /// pre-Solstice chain ever had; the reader `canon_chain.rs` takes a missing epoch as 1 too), so the Solstice chain's first epoch
    /// closes step the ring from a true entry. `shards_digest` is the one-shard value (`canon_shards_digest(&[])`).
    fn from(o: CanonStateV76) -> Self {
        let e = o.index / (crate::canon_carrier_core::EPOCH as u64);
        Self { index: o.index, c: o.c, window: o.window, seqs: o.seqs, k: [(e, 1, 0), (e + 1, 1, 0), (e + 2, 1, 0)], shards_digest: crate::canon_chain::canon_shards_digest(&[]) }
    }
}

/// ⭐⭐ SH5c (2026-11-29) — main's `NoteTransition` exactly as the release before Solstice writes it (Solstice added `tag_epoch`, the
/// epoch a spend states its tags for; a pre-Solstice block stated none, which its own rules never read).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteTransitionV76 {
    pub agg: Vec<u8>,
    #[serde(default)]
    pub tag_agg: Vec<u8>,
    pub tuples: Vec<u8>,
    pub shape: [u32; 8],
    // A-F156 F18 (2026-11-29): main writes `clock_ms` as a FIXED 8-byte little-endian integer (`postcard::fixint::le`); the frozen copy
    // read it as a varint, so every real checkpoint desynchronised eight bytes into its first note transition ("Hit the end of buffer").
    // A serde attribute is part of the layout: the drift census now compares them (S-FROZEN-LAYOUT-DRIFT).
    #[serde(default, with = "postcard::fixint::le")]
    pub clock_ms: u64,
    #[serde(default)]
    pub bodies: [u8; 32],
}

/// ⭐⭐ SH5c (2026-11-29) — main's `FoldCarry` exactly as the release before Solstice writes it: its `ancestors` and `unfolded` carry
/// whole BLOCKS, which the frozen layout must read as `BlockV76` (the census S-FROZEN-LAYOUT-DRIFT reached `Block` via
/// `FoldCarry.unfolded` after the first three frozen types landed). `DaaSample` is shared and unchanged.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FoldCarryV76 {
    pub window: Vec<crate::dag::DaaSample>,
    pub ancestors: Vec<(BlockV76, u128, u64)>,
    pub ancestor_windows: Vec<([u8; 32], Vec<crate::dag::DaaSample>)>,
    pub unfolded: Vec<(BlockV76, u128, u64)>,
    pub covered: Vec<([u8; 32], u128, u64)>,
    #[allow(clippy::type_complexity)]
    pub sidecars: Vec<([u8; 32], Option<crate::cover::CoverKey>, Vec<Vec<u8>>, Vec<Vec<u8>>)>,
}

impl From<FoldCarryV76> for crate::sync::FoldCarry {
    fn from(o: FoldCarryV76) -> Self {
        Self {
            window: o.window,
            ancestors: o.ancestors.into_iter().map(|(b, w, h)| (b.up(), w, h)).collect(),
            ancestor_windows: o.ancestor_windows,
            unfolded: o.unfolded.into_iter().map(|(b, w, h)| (b.up(), w, h)).collect(),
            covered: o.covered,
            // ⛔ ROOT-TABLES: the schema-76 carry kept no aggregate tables (it predates them), so it maps in with none
            sidecars: o.sidecars.into_iter().map(|(id, key, wide, txs)| (id, key, wide, txs, Vec::new())).collect(),
        }
    }
}

impl From<NoteTransitionV76> for crate::note_transition::NoteTransition {
    fn from(o: NoteTransitionV76) -> Self {
        Self { agg: o.agg, tag_agg: o.tag_agg, tuples: o.tuples, shape: o.shape, clock_ms: o.clock_ms, bodies: o.bodies, tag_epoch: 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐⭐ SH5c PIN — REAL PRE-SOLSTICE BYTES CROSS THE UPGRADE: a schema-76 checkpoint written by the deployed release (the live
    /// origin's `state-27780.snap`, named by `MONEROUSD_V76_FIXTURE`; never committed — a live node's snapshot is its own) decodes
    /// through the frozen layout; before Solstice is active the door refuses it with the operator's instruction; once the chain's
    /// own ledger says Active, it migrates into this release's schema with the chain's tip, height and work unchanged.
    /// Absent fixture: the test is IGNORED by default (a fresh clone holds no live node's file), and run by name without one it
    /// FAILS. It used to pass as "SKIPPED", a check that could not fail (MEASURED 2026-11-29: a run with no checkpoint named
    /// filed it as a PASS). Run it with `MONEROUSD_V76_FIXTURE=<a schema-76 checkpoint>` and `--include-ignored`.
    #[test]
    #[ignore = "needs MONEROUSD_V76_FIXTURE: a schema-76 checkpoint (scratchpad/net/upgrade.py saves one; ~/.usdmd-fixtures)"]
    fn sh5c_real_v76_bytes_cross_the_upgrade_only_once_solstice_is_active() {
        let path = crate::penv::var("MONEROUSD_V76_FIXTURE")
            .expect("⛔ sh5c: MONEROUSD_V76_FIXTURE names no schema-76 checkpoint, so this run proves nothing (it does not pass as skipped)");
        // a checkpoint a RIG network wrote (net.py: MONEROUSD_NET=rig) is judged by the rig's own table (its 61-block period), as
        // the node that resumes it is: `MONEROUSD_V76_FIXTURE_RIG=1` (run 7's n0 checkpoint, halted at H-1 = 243, H = 244)
        // O1-INFINITY-REVIEWED: a TEST reading one fixture file of the node's own O(1) checkpoint (a constant-size snapshot), not a
        // node reconstructing state from storage; the metric here is the frozen layout's decode, a function of the schema only
        if crate::penv::var("MONEROUSD_V76_FIXTURE_RIG").is_ok_and(|v| v == "1") {
            crate::params::RIG_NETWORK_FOR_TEST.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        let bytes = std::fs::read(&path).expect("the fixture reads");
        let old = match postcard::from_bytes::<NodeSnapshotV76>(&bytes) {
            Ok(old) => old,
            Err(e) => panic!("⛔ SH5c (A-F156): real v76 bytes do not decode through the frozen layout: {e}"),
        };
        assert_eq!(old.schema, 76, "PRECONDITION: a schema-76 checkpoint");
        // the ONE height rule (A-F155): in force at the height this node resumes at (the checkpoint's next) or not
        let window_len = crate::deployment::normal_window_len(crate::params::REWARD_EPOCH_BLOCKS_DEFAULT);
        let in_force = old.peg.deployments().active_at(crate::deployment::SOLSTICE_1_0_NAME, old.height + 1, window_len);
        let (tip, blue, height) = (old.tip_block.header.parents.clone(), old.blue_score, old.height);
        if in_force {
            let new = migrate_snapshot(&bytes)
                .unwrap_or_else(|e| panic!("⛔ SH5c: the handoff refused a checkpoint whose chain decided Solstice: {e}"))
                .expect("⛔ SH5c: a schema-76 checkpoint was not recognised at the handoff");
            assert_eq!(new.schema, crate::persist::SNAPSHOT_SCHEMA, "⛔ SH5c: the migrated checkpoint is not at this schema");
            assert_eq!((new.tip_block.header.parents.clone(), new.blue_score, new.height), (tip.clone(), blue, height), "⛔ SH5c: the migration moved the chain");
            eprintln!("[sh5c] the real checkpoint (height {height}, window {}) migrated at the handoff; H = {:?}", old.peg.deployments().window,
                      old.peg.deployments().activation_height(crate::deployment::SOLSTICE_1_0_NAME, window_len));
        } else {
            assert!(migrate_snapshot(&bytes).is_err(), "⛔ SH5c: a checkpoint before Solstice's activation was migrated");
        }
        let mut active = old;
        active.peg.deployments_mut().states.insert(crate::deployment::SOLSTICE_1_0_NAME.to_string(), crate::deployment::DeployState::Active(1));
        let new = active.up();
        assert_eq!((new.tip_block.header.parents.clone(), new.blue_score, new.height), (tip, blue, height), "⛔ SH5c: the migration moved the chain");
        assert!(new.finality_voted_epochs.is_empty() && new.record_refused.is_empty(), "⛔ SH5c: a field the old release never had was not defaulted");
    }
}
