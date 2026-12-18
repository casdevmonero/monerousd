// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! Block + header types for the GHOSTDAG ledger. Width>1: a block commits to MANY parents (the
//! tips its producer observed), so the ledger is a directed acyclic graph, never a linear chain.
//! Every root in the header is a COMMITMENT (Pillar-1 private: no raw witness in a header); the
//! amounts, keys, and linkages live inside the confidential ZK notes those roots commit to.

use crate::fixed::FixedBytes;
use serde::{Deserialize, Serialize};

use crate::hash::Hash32;

/// Postcard 1.1 encodes a byte slice and a sequence of u8 with the same length and
/// contents. Send these columns to the codec as one slice, including inside a carried
/// block or a stored window. Reopening a checkpoint needs no version or auxiliary cache.
/// JSON keeps its sequence representation and still requires an array on input.
pub(crate) mod byte_field {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(data: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            data.serialize(s)
        } else {
            s.serialize_bytes(data)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        if d.is_human_readable() {
            Vec::deserialize(d)
        } else {
            serde_bytes::deserialize(d)
        }
    }
}

/// The canonical genesis header (version 1, no parents, zero roots, `BOOTSTRAP_WORK`). Exposed on the lib so
/// BOTH the daemon `run_serve` AND the in-process [`crate::serve::run_in_process`] (the phone's own node) build
/// the IDENTICAL genesis — a genesis match is the hard precondition for two nodes to share a chain.
pub fn genesis_header() -> BlockHeader {
    BlockHeader {
        // Genesis carries no output notes, so its commitment is the hash of the empty payload — derived,
        // never a magic constant, so every node computes the identical genesis id.
        output_notes_root: Hash32::hash(&[]),
        note_commitments_root: Hash32::hash(&[]),
        nullifier_tags_root: Hash32::hash(&[]),
        // Genesis ships no locator tags and no account targets, so both sidecar commitments are the hash of
        // the empty payload — derived by the SAME `da_sidecar_root_of` every verifier uses, never a magic
        // constant, so every node computes the identical genesis id.
        oli_tags_root: da_sidecar_root_of(&[]),
        account_targets_root: da_sidecar_root_of(&[]),
        // Genesis deletes nothing — the empty deletion sidecar, derived like its siblings above.
        // Genesis bonds no validator — the empty bond sidecar, derived like its siblings above.
        bond_set_root: da_sidecar_root_of(&[]),
        // Genesis registers no @username/group — the empty directory sidecar, derived like its siblings above.
        dir_set_root: da_sidecar_root_of(&[]),
        // Genesis anchors no letters — the empty letter sidecar, derived like its siblings above.
        letter_set_root: da_sidecar_root_of(&[]),
        tag_evidence_root: da_sidecar_root_of(&[]),
        level_root: Hash32::ZERO, fold_ordinal: 0, fold_commit: Hash32::ZERO, band_ordinal: 0, band_commit: Hash32::ZERO,
        // Genesis credits nothing that needs justifying — the empty credit sidecar, same derivation.
        credit_set_root: da_sidecar_root_of(&[]),
        // Genesis carries no transition — the empty transitions commitment, derived the same way.
        transitions_root: empty_transitions_root(),
        cover_seed_commit: crate::hash::Hash32::ZERO,
        member_ring_commit: crate::hash::Hash32::ZERO,
        solstice_root: crate::hash::Hash32::ZERO,
        solstice_pay: 0,
        solstice_objects: crate::hash::Hash32::ZERO,
        solstice_ledger_bind: 0,
        pair_notes_root: crate::hash::Hash32::ZERO,
        solstice_part_ios: Vec::new(),
        solstice_part_ledger_ios: Vec::new(),
        solstice_parts_root: Hash32::ZERO,
        solstice_sidecars_root: Hash32::ZERO,
        solstice_parts: 0,
        solstice_ledger_tree_io: Hash32::ZERO,
        solstice_part_da_roots: Vec::new(),
        solstice_part_bodies: Vec::new(),
        solstice_spacing_ms: 0,
        solstice_part_sidecars: Vec::new(),
        solstice_part_counts: Vec::new(),
        solstice_held: 0,
        version: 1,
        parents: vec![],
        timestamp: 0,
        nonce: 0,
        work: crate::miner::BOOTSTRAP_WORK,
        pow_bind: Hash32::ZERO,
        tx_merkle_root: Hash32::ZERO,
        frontier_root: Hash32::ZERO,
        nullifier_root: Hash32::ZERO,
        sparse_root: crate::hash::Hash32::ZERO,
        chain_acc: [0u8; 16],
        miner_commitment: Hash32::ZERO,
        account_root: Hash32::ZERO,
    }
}

/// ⛔⛔⛔ THE GENESIS BLOCK NAMES ITS NETWORK — a chain's public id must identify the chain.
///
/// [`genesis_header`] above is all-constant: every field is `0`/`ZERO`, with no network input anywhere. Its
/// block id is therefore a GLOBAL CONSTANT — byte-identical on every network — and `chain_id` in `/get_info`
/// is exactly that block id. So `chain_id` could not distinguish two networks, and the wallet's fork-detector,
/// which compares precisely that value, reported AGREEMENT between nodes that shared no chain at all.
///
/// The DSYNC adopt gate meanwhile compares the per-network id prefix, so the two answered differently. Measured
/// live on one machine: three nodes all reporting `chain_id 449560a82e7d06df`, every adopt returning
/// `GenesisMismatch`, permanently. A node started with no `MONEROUSD_NET` takes the mainnet prefix while every
/// wallet-spawned node passes testnet, so ordinary users hit this by default — their node meshed over Tor,
/// exchanged DSYNC bundles, refused every one, and extended its own chain while looking perfectly healthy.
/// Funds could not move between two devices because neither could ever adopt the other's chain. An invisible
/// split is far worse than a loud one.
///
/// Making the id a pure function of the network fixes both sides at once: two nodes on one network agree by
/// construction, two on different networks are now VISIBLY different at `chain_id`, and the fork-detector, the
/// RPC and the adopt gate finally answer the same question the same way. This is a network-identity input, the
/// same parity value every node on the network computes for itself — it selects no role and grants no party
/// anything. `pow_bind` carries it because genesis has no proof-of-work to bind, leaving the field free.
pub fn genesis_header_for_network(network_id_prefix: &[u8]) -> BlockHeader {
    let mut h = genesis_header();
    h.pow_bind = Hash32::hash(network_id_prefix);
    h
}

/// A block id is the blake3 digest of its canonically-encoded header.
pub type BlockId = Hash32;

/// A GHOSTDAG block header.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct BlockHeader {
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
    /// ⭐⭐⭐ DB-165 — THE HEADER'S COMMITMENT TO [`Block::note_commitments`].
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
    /// ⭐⭐⭐ P4′a — THE HEADER'S COMMITMENT TO THE BODY'S LOCATOR TAGS ([`Block::oli_tags`]).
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
    /// ⭐⭐⭐ P4′a — THE HEADER'S COMMITMENT TO THE BODY'S ACCOUNT-DA TARGETS ([`Block::account_targets`]).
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
    /// ⭐⭐⭐ THE HEADER'S COMMITMENT TO THE BODY'S VALIDATOR-BOND SET ([`Block::bond_set`]).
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
    /// ⭐⭐⭐ THE HEADER'S COMMITMENT TO THE BODY'S DIRECTORY SET ([`Block::dir_set`]) — the on-chain
    /// @username + Letter-group registrations this block applies. The DISCOVERY twin of `bond_set_root`:
    /// a directory (usernames, group listings) is CONSENSUS-ORDERED state that every node must reconstruct
    /// identically by FOLDING the chain — NOT a per-node disk cache (which was a pre-DA artifact that made
    /// local disk a mini-authority, violating DA-is-the-ledger + no-local-storage). Each carried entry is
    /// ML-DSA-authenticated and re-verified at apply, so first-come/owner-continuity is decided by canonical
    /// chain order, not a gossip race. `blake3(dir_set)` — a 32-byte COMMITMENT, never the payload, so a
    /// stripped or swapped registration is a DIFFERENT block (`validate_structural` refuses it).
    #[serde(default)]
    pub dir_set_root: Hash32,
    /// ⭐⭐⭐ THE HEADER'S COMMITMENT TO THE BODY'S LETTER SET ([`Block::letter_set`]) — the on-chain anchor
    /// of the Letter messenger's DA content stream. The block carries only 32-byte COMMITMENTS (constant
    /// cover-padded shape, [`crate::letter::LETTER_CMS_PER_BLOCK`]); the sealed blobs ride the record layer's
    /// letter lane and every fetched blob is VERIFIED against these committed values (a forged or swapped
    /// backfill blob is refused fail-closed). `blake3(letter_set)` — 32 bytes, constant whatever the real
    /// mail volume, so a stripped or swapped set is a DIFFERENT block.
    #[serde(default)]
    pub letter_set_root: Hash32,
    /// ⭐ PRIVATE SHARDING §2.2 — the header's commitment to [`Block::tag_evidence`], so a relay that strips or replaces a block's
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
    /// ⭐⭐⭐ §BA — THE HEADER'S COMMITMENT TO THE BODY'S CREDIT SET ([`Block::credit_set`]).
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
    /// ⭐⭐⭐ DB-223 — THE HEADER'S COMMITMENT TO THE BODY'S CARRIED TRANSITIONS ([`Block::note_transition`],
    /// [`Block::cover_transition`], [`Block::member_transition`]), [`transitions_root_of`].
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
    /// ⭐ SOLSTICE V2 (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md) — THE BLOCK'S SUCCINCT COMMITMENT:
    /// `blake3(D ‖ P)`, `D` = `usdm_agg::span_fold_ssa::block_events_digest` of the block's items (what a span fold proof
    /// states for this record, so a node holding no body checks the span's transition against the headers alone), `P` = the
    /// hash of the span proof the block carries (zero when none). Bound into the id: a stripped or swapped proof, or other
    /// items under the same id, is a different block. cons: 32 B a header, constant.
    #[serde(default)]
    pub solstice_root: Hash32,
    /// ⭐ SOLSTICE V2-d — how many payments the block's ONE root covers (0 or a power of two ≤ `span_fold_ssa::PAY`; a
    /// producer pads by repeating its last payment, which the fold makes lose). With `solstice_root` it is everything a node
    /// holding no body needs to check a span proof (`span_fold_ssa::verify_span`). cons: 4 B a header.
    #[serde(default)]
    pub solstice_pay: u32,
    /// ⭐ SOLSTICE V2-g — the block's objects digest (`usdm_agg::span_fold_ssa::objects_digest` of `Block::solstice_object_items`):
    /// what a span proof binds the block's object region to. cons: 32 B a header.
    #[serde(default)]
    pub solstice_objects: Hash32,
    /// ⭐ SOLSTICE V2-j (3) — the length of the block's ledger node's bind (`tree_ssa::LedgerStatement::bind`), so a node
    /// holding no body lays the ledger kind's program and checks the ONE root (`block_tree(n)`, payments then ledger) by its
    /// io. A wrong length only selects a program the root's own kind does not match: the block is refused. cons: 4 B a header.
    #[serde(default)]
    pub solstice_ledger_bind: u32,
    /// ⭐ SOLSTICE D6′ — the header's commitment to the block's PAIR lane (`Block::pair_notes`), bound into the id like
    /// `note_commitments_root`: a relay that stripped or swapped a pair note must produce a different block. cons: 32 B a header.
    #[serde(default)]
    pub pair_notes_root: Hash32,
    /// ⭐ SOLSTICE SC5 (b) (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md) — the SUBTREE IO of each of the block's k parts
    /// (`span_fold_ssa::part_io`, lifted), in part order: empty for a one-part block. The block door checks natively that they
    /// recombine with the ledger and the payouts into the root's io (`recombine_io`), so every shard's span proof is checked
    /// against its OWN part io here — shard proofs are independent, and a part's custodian needs no other shard's bodies. Bound into
    /// the id. cons: k × 32 B a header (≤ 256 B at PARTS_MAX = 8).
    #[serde(default)]
    pub solstice_part_ios: Vec<Hash32>,
    /// ⭐ SOLSTICE SC8 R3 (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md 'SC8 R3') — each part's LEDGER io (`tree_ssa::ledger_io` of its
    /// slot ledger's statement), in part order: empty for a one-part block. With `solstice_part_ios` and the payouts above the parts,
    /// a node that holds only SOME parts recombines the root's io (`span_fold_ssa::recombine_io`, `tree_ssa::ledger_tree_io_of_ios`)
    /// and checks only the parts it holds against their bodies (`node::solstice_root_recombines`). Bound into the id. FORMAT.
    /// cons: k × 32 B a header.
    #[serde(default)]
    pub solstice_part_ledger_ios: Vec<Hash32>,
    /// ⭐⭐ SOLSTICE SC8b step 4 — THE PARTS ROOT: one Merkle root over every part's header tuple (`part_tuple_leaf`: subtree io, ledger
    /// io, DA root, body commitment, sidecar), so a header constant in k commits what the five per-part lists name; a part carries its
    /// tuple and its path to it. ZERO for a one-part block. Bound into the id. FORMAT (Solstice).
    #[serde(default)]
    pub solstice_parts_root: Hash32,
    /// ⭐ SC8b step 4e — the block's PART COUNT k, stated once (0 for a one-part block), so `parts_of` never reads a k-sized list's
    /// length. Bound into the id. FORMAT (Solstice).
    #[serde(default)]
    pub solstice_parts: u32,
    /// ⭐ SC8b step 4 — the block's LEDGER-TREE io (`tree_ssa::ledger_tree_io_of_ios` of the part ledger ios, eight u32 LE lanes): what
    /// each part's ledger path tops at and its recombination path closes with. ZERO for a one-part block. Bound into the id.
    #[serde(default)]
    pub solstice_ledger_tree_io: Hash32,
    /// ⭐⭐ SC8b 4e stage 3b — THE SIDECARS ROOT: one Merkle root (`parts_root`) over a wide block's k part SIDECAR digests
    /// (`part_sidecar_digest`), ZERO for a one-part block. It is final as soon as the lanes are laid (before any proof), so the
    /// cross-node accumulators fold it (`fold_lane_of`) and the three lane roots are rooted over it (`lane_sidecars`) — the parts root,
    /// resealed after the ledger proofs, could not be folded at produce time. A carried part proves its digest to it by its path's
    /// `sidecar_merkle` (`sidecar_holds`). Bound into the id. FORMAT (Solstice). SCALE: 32 B a header for any k; ⌈log₂ k⌉ × 33 B a
    /// carried part. AI RESISTANT (b): a function of the header and the carried bytes.
    #[serde(default)]
    pub solstice_sidecars_root: Hash32,
    /// ⭐ SOLSTICE SC8 R6a (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md 'R6 REFINED') — each part's PAIR LANE data-availability root
    /// (`usdm_decider::da_whir::commitment_root` of the lane: the WHIR Reed–Solomon commitment B6 samples), in part order; empty for a
    /// one-part block. Under the switch a payment's outputs ride the pair lanes (D6′), outside the record payload's DA, so once a part
    /// reaches only its custodians its payees' notes must be sampled by every node against this root (`da_whir::
    /// verify_sample_at_root`: no bundle travels). Bound into the id. FORMAT. cons: k × 32 B a header.
    #[serde(default)]
    pub solstice_part_da_roots: Vec<Hash32>,
    /// ⭐⭐ SOLSTICE SC8 g3 (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC8 g3 + g5") — each part's PAYMENT BODIES commitment
    /// (`tx_bodies_commit` under the block's cover key over the part's bodies, `part_body_range`), in part order; empty for a one-part
    /// block. The note transition's `bodies` then commits these k values and the tables (`carried_commit_parts`), so a node holding
    /// some parts checks each of its parts' bodies against its own entry and the whole commitment against the header — the verdict a
    /// whole holder reaches. Keyed by the cover key (as `bodies` is): an outsider cannot test a guessed transaction against it. Bound
    /// into the id. FORMAT. cons: k × 32 B a header.
    #[serde(default)]
    pub solstice_part_bodies: Vec<Hash32>,
    /// ⭐ SOLSTICE SC8 — the block spacing its epoch targets (the chain's ring, `Node::canon_k`: `spacing_of(k, seats)`), 0 for a one-part
    /// epoch (today's `MESH_TARGET_SPACING_MS`). The DAA reads the MEDIAN of its window's statements (a lying producer moves one
    /// sample, as a lying timestamp does), and the fold holds each to the ring (a wrong one is a misfit: its items lose). Bound into
    /// the id. cons: 4 B a header.
    #[serde(default)]
    pub solstice_spacing_ms: u32,
    /// ⭐ SOLSTICE SC8-g1 — each of a wide block's k parts' SIDECAR digest (`part_sidecar_digest`: its tag slice, its note-commitment
    /// slice and its locator-tag slice), empty for a one-part block: what a custodian holding only its part checks that part
    /// against. Bound into the id. cons: k × 32 B a header.
    #[serde(default)]
    pub solstice_part_sidecars: Vec<Hash32>,
    /// ⭐ SOLSTICE SC3p — each part's payment count when the block's parts are its SHARDS' (lockstep: part j holds shard j's payments,
    /// 0 … 32); EMPTY for D5's consecutive form (parts of 32 but the last, derived from `solstice_pay`). The root's tree is
    /// `tree_ssa::tree_of_parts` of [`block_part_counts`]. Bound into the id. cons: 4 B a part.
    #[serde(default)]
    pub solstice_part_counts: Vec<u32>,
    /// ⭐⭐ SOLSTICE OBJ-ROOM (docs/SC9-PADS-OBJECT-ROOM-DEEP-AUDIT-20261125.md) — a TIED block's part 0 HELD slots: its last
    /// `solstice_held` slots are the dummy leaf (no body, no pad; `usdm_agg::pad_tie::TieInputs::held`), so their 8 lane cells each
    /// carry the block's unstated tags (the reward's, the payouts', its objects', its unstated spends'). 0 for every other block.
    /// It states the unstated tags' room, a count every holder already reads from the plain object items; never a real count.
    /// Bound into the id (only when nonzero, so every block made before it keeps its id). cons: 8 B in the id preimage when set.
    #[serde(default)]
    pub solstice_held: u32,
}

/// ⭐ SC3p — the payments a part holds (`usdm_agg::tree_ssa::PART_PAYMENTS`, which this crate does not depend on; pinned equal in
/// `node::agg_tree_tests`).
pub const PART_PAYMENTS: usize = 32;

/// ⭐⭐ SC8b 4e stage 3 — a header's STATED part counts (the padded lockstep form's: a stated list marks it): its list while the list
/// stands, else — a header that states its part count k (`solstice_parts`) AND payments (`solstice_pay`, a padded busy block's 32 k) —
/// k parts of `PART_PAYMENTS` slots (SC9: every padded part is its slots), else none (a one-part block, or D5's consecutive form, read by `block_part_counts`).
#[must_use]
pub fn stated_part_counts(h: &BlockHeader) -> Vec<u32> {
    if !h.solstice_part_counts.is_empty() {
        return h.solstice_part_counts.clone();
    }
    // a quiet wide block (no payments) states its part count for `parts_of` but no counts: its pay is zero, a padded busy block's 32 k
    if h.solstice_parts > 0 && h.solstice_pay > 0 {
        return vec![PART_PAYMENTS as u32; h.solstice_parts as usize];
    }
    Vec::new()
}

/// ⭐ U1h-B7 — part `j`'s STATED count in O(1) (what [`stated_part_counts`] gives at `j`, never its k-long list): its list entry
/// while the list stands, else a padded busy block's `PART_PAYMENTS` slots, else none.
#[must_use]
pub fn stated_part_count(h: &BlockHeader, j: usize) -> Option<u32> {
    if !h.solstice_part_counts.is_empty() {
        return h.solstice_part_counts.get(j).copied();
    }
    (h.solstice_parts > 0 && h.solstice_pay > 0 && j < h.solstice_parts as usize).then_some(PART_PAYMENTS as u32)
}

/// ⭐ SC3p — a header's part counts: its stated ones, else D5's consecutive form from `solstice_pay` (parts of
/// `tree_ssa::PART_PAYMENTS` but the last; one part for a block of ≤ 32).
#[must_use]
pub fn block_part_counts(h: &BlockHeader) -> Vec<usize> {
    let stated = stated_part_counts(h);
    if !stated.is_empty() {
        return stated.iter().map(|c| *c as usize).collect();
    }
    let n = h.solstice_pay as usize;
    let p = PART_PAYMENTS;
    let mut v = vec![p; n / p];
    if n % p != 0 || v.is_empty() {
        v.push(n % p);
    }
    v
}

/// §RF-3 — THE ONE SPELLING of a header seed's commitment as the header's word: the 8 lanes of
/// `usdm_decider::slot_ledger::seed_commit_native(seed)`, each a canonical KoalaBear element, as u32 LE. The producer
/// writes it with this and the door reads it back with [`cover_seed_commit_lanes`]; no second encoder exists.
#[must_use]
pub fn cover_seed_commit_of(seed: usdm_decider::poseidon2_compress::Digest) -> Hash32 {
    let lanes = usdm_decider::slot_ledger::seed_commit_native(seed);
    let mut b = [0u8; 32];
    for (c, v) in lanes.iter().enumerate() {
        b[4 * c..4 * c + 4].copy_from_slice(&(*v as u32).to_le_bytes());
    }
    Hash32(b)
}

/// The door's read of `cover_seed_commit`: its 8 lanes, or `None` when a lane is not a canonical KoalaBear element (a
/// non-canonical word would name one commit by two headers — one consensus object, one encoding).
#[must_use]
pub fn cover_seed_commit_lanes(h: &Hash32) -> Option<usdm_decider::poseidon2_compress::Digest> {
    use p3_field::PrimeField64;
    let p = <usdm_decider::hiding_decider::Fa4 as PrimeField64>::ORDER_U64;
    let mut d = [0u64; usdm_decider::poseidon2_compress::DIGEST_LANES];
    for (c, w) in h.as_bytes().chunks_exact(4).enumerate() {
        let v = u64::from(u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
        if v >= p {
            return None;
        }
        d[c] = v;
    }
    Some(d)
}

#[cfg(all(test, feature = "pins-core"))]
mod cover_seed_commit_tests {
    /// §RF-3 — the header word round-trips to the ledger's bound lanes, distinct seeds commit apart, and a non-canonical
    /// lane is refused (the tamper that must REJECT).
    #[test]
    fn the_header_seed_commit_round_trips_and_a_non_canonical_word_is_refused() {
        let (s1, s2) = ([1u64, 2, 3, 4, 5, 6, 7, 8], [9u64, 2, 3, 4, 5, 6, 7, 8]);
        let h1 = super::cover_seed_commit_of(s1);
        assert_eq!(super::cover_seed_commit_lanes(&h1), Some(usdm_decider::slot_ledger::seed_commit_native(s1)));
        assert_ne!(h1, super::cover_seed_commit_of(s2), "two seeds, one commit");
        assert_ne!(h1, crate::hash::Hash32::ZERO, "a real seed commits ZERO — the no-ledger marker is ambiguous");
        let mut bad = h1;
        bad.0[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(super::cover_seed_commit_lanes(&bad), None, "⛔ a non-canonical lane was read as a commit");
    }
}

/// ⭐ DB-223 — THE ONE definition of a block's transitions commitment, used by the producer to SEAL
/// [`BlockHeader::transitions_root`] and by every verifier to CHECK it. blake3 over a domain tag and, for each of the
/// note, cover and member transitions in that order, a presence byte and (when present) the length-prefixed postcard
/// encoding. An absent transition is the presence byte 0 — a claim like any other, never a skip. (DB-353's band
/// transition rode here as a fourth part for one day and left again: the band travels by RELAY, never in a block —
/// docs/DB-353-BAND-DOOR-SPEC.md §11.10.)
pub fn transitions_root_of(
    note: Option<&crate::note_transition::NoteTransition>,
    cover: Option<&crate::note_transition::CoverTransition>,
    member: Option<&crate::member_transition::MemberTransition>,
) -> Hash32 {
    let mut buf = b"MUSD/block-transitions/v1".to_vec();
    let mut part = |enc: Option<Result<Vec<u8>, postcard::Error>>| match enc {
        None => buf.push(0),
        Some(Ok(bytes)) => {
            buf.push(1);
            buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(&bytes);
        }
        // An unencodable transition commits a distinct marker, so it can never collide with a real one.
        Some(Err(_)) => buf.push(2),
    };
    // ⭐ SOLSTICE SC8-L2 (A-F129): under the switch a ledger's proof is committed by its DIGEST form (`agg_commit_form`), so the
    // envelope may carry that form instead of the proof and the commitment is the same either way (one encoding)
    part(note.map(|nt| if crate::params::canon_live() { postcard::to_allocvec(&agg_commit_form(nt)) } else { postcard::to_allocvec(nt) }));
    part(cover.map(postcard::to_allocvec));
    part(member.map(postcard::to_allocvec));
    Hash32::hash(&buf)
}

/// ⭐ SOLSTICE SC8-L2 (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md A-F129) — A LEDGER PROOF'S DIGEST FORM: the domain prefix then
/// blake3 of the proof (`AGG_DIGEST_FORM_BYTES` in all). A proof already in that form is its own form; an empty proof (none
/// carried) stays empty. A real proof is a postcard'd WHIR proof of tens of kilobytes, never this 50-byte shape.
pub const AGG_DIGEST_FORM: &[u8] = b"MUSD/ledger-agg-digest/v1";
/// The digest form's length.
pub const AGG_DIGEST_FORM_BYTES: usize = AGG_DIGEST_FORM.len() + 32;

/// Is `agg` a proof's digest form (a proof that left the common wire)?
#[must_use]
pub fn is_agg_digest_form(agg: &[u8]) -> bool {
    agg.len() == AGG_DIGEST_FORM_BYTES && agg.starts_with(AGG_DIGEST_FORM)
}

/// `agg`'s digest form (see [`AGG_DIGEST_FORM`]).
#[must_use]
pub fn agg_digest_form(agg: &[u8]) -> Vec<u8> {
    if agg.is_empty() || is_agg_digest_form(agg) {
        return agg.to_vec();
    }
    let mut v = AGG_DIGEST_FORM.to_vec();
    v.extend_from_slice(Hash32::hash(agg).as_bytes());
    v
}

/// A note transition as the transitions commitment hashes it under the switch: its proof by digest form, the rest as carried.
#[must_use]
pub fn agg_commit_form(nt: &crate::note_transition::NoteTransition) -> crate::note_transition::NoteTransition {
    crate::note_transition::NoteTransition { agg: agg_digest_form(&nt.agg), ..nt.clone() }
}

/// ⭐ SC8-L2 — DOES THIS BLOCK'S ROOT PROVE ITS LEDGERS? Under the switch, exactly when its header states payments: the door then
/// verifies the one root against the header's io (`spend_evidence::block_spends_are_evidenced`, refused otherwise), whose ledger
/// node proves every ledger's proof against the statement the native verify would check (`tree_ssa::prove_ledger_node` over
/// `tree_ledger_stated`'s bind), and the fold credits only root-proven statements. The ONE predicate the envelope's strip and the
/// native verify's acceptance of a digest form both read.
#[must_use]
pub fn root_proves_ledgers(h: &BlockHeader) -> bool {
    crate::params::canon_live() && h.solstice_pay > 0
}

/// ⭐⭐ SOLSTICE SC8 g3 — THE COMMON GOSSIP'S FORM OF A WIDE BLOCK once parts travel to their custodians
/// (`chain_timing::PARTS_TO_CUSTODIANS`): part 0 only (every node's); each part j ≥ 1 reaches its custodians by the part fetch (g5,
/// `PartBody`), checked against its header sidecar there. `None` (the block as it is) for a one-part block, while the switch is off,
/// or for a body that is already part 0 alone. Per node a block then costs the frame's fixed part plus the parts it custodies.
fn parts_off_the_wire(block: &Block) -> Option<Block> {
    if !(crate::chain_timing::PARTS_TO_CUSTODIANS && wide_lanes(block)) || held_part_list(block).len() <= 1 {
        return None;
    }
    strip_to_parts(block, &|_| false)
}

/// ⭐ SC8-L2 — the envelope's form of a block: where its root proves its ledgers, every ledger's proof in digest form (the producer
/// keeps its own block whole); otherwise the block as it is.
fn ledgers_off_the_wire(block: &Block) -> Option<Block> {
    if !root_proves_ledgers(&block.header) {
        return None;
    }
    let off = |nt: &crate::note_transition::NoteTransition| crate::note_transition::NoteTransition { agg: agg_digest_form(&nt.agg), ..nt.clone() };
    let strip = block.note_transition.as_ref().is_some_and(|nt| !nt.agg.is_empty() && !is_agg_digest_form(&nt.agg))
        || block.solstice_ledgers.iter().any(|nt| !nt.agg.is_empty() && !is_agg_digest_form(&nt.agg));
    strip.then(|| Block { note_transition: block.note_transition.as_ref().map(off), solstice_ledgers: block.solstice_ledgers.iter().map(off).collect(), ..block.clone() })
}

/// The transitions commitment of a block that carries none (genesis, idle blocks, header literals).
pub fn empty_transitions_root() -> Hash32 {
    transitions_root_of(None, None, None)
}

/// THE ONE definition of a block's nullifier-tag commitment — used by the producer to SET
/// `BlockHeader::nullifier_tags_root` and by every verifier to CHECK it, so the two can never drift.
/// `blake3(tag0 ‖ tag1 ‖ …)` in the block's own tag order; an empty set commits `blake3("")`.
/// ⭐ SOLSTICE SC8-g1 — PART j's SIDECAR DIGEST: its slice of the block's tag lane (`BLOCK_FIXED_NULLIFIER_COUNT` tags a part), of its
/// note-commitment carrier (`BLOCK_FIXED_NOTE_COUNT` × `NOTE_COMMITMENT_BYTES` a part) and of its locator tags
/// (`OLI_TAGS_PADDED_BYTES` a part), domain-separated by j; a slice past a lane's end reads empty.
#[must_use]
pub fn part_sidecar_digest(block: &Block, j: usize) -> Hash32 {
    // ⭐ SC8 g3: the part's slices at its POSITION in this body (`part_pos`); the per-block note carrier stays indexed by the part
    let p = part_pos(block, j).unwrap_or(usize::MAX / 2);
    let at = |b: &[u8], w: usize, i: usize| -> Vec<u8> {
        i.checked_mul(w).and_then(|a| b.get(a..(a + w).min(b.len()))).map(<[u8]>::to_vec).unwrap_or_default()
    };
    let slice = |b: &[u8], w: usize| -> Vec<u8> { at(b, w, p) };
    let tw = crate::cover::BLOCK_FIXED_NULLIFIER_COUNT;
    let tags: Vec<u8> = part_tags(block, j).map(|t| t.iter().flatten().copied().collect()).unwrap_or_default();
    let mut pre = Vec::new();
    pre.extend_from_slice(b"MONEROUSD-SC8-PART-SIDECAR-v1");
    pre.extend_from_slice(&(j as u32).to_le_bytes());
    for part in [
        tags,
        at(&block.note_commitments, crate::cover::BLOCK_FIXED_NOTE_COUNT * crate::cover::NOTE_COMMITMENT_BYTES, j),
        slice(&block.oli_tags, OLI_TAGS_PADDED_BYTES),
        slice(&block.pair_notes, crate::cover::PAIR_LANE_BYTES), // ⭐ SC8-g2: the part's own pair lane
    ] {
        pre.extend_from_slice(&(part.len() as u32).to_le_bytes());
        pre.extend_from_slice(&part);
    }
    Hash32::hash(&pre)
}

/// ⭐ SOLSTICE SC8-g1 — a block's per-part sidecar digests: one a part of a wide block (1 + `solstice_ledgers`), none for one part.
#[must_use]
pub fn part_sidecars_of(block: &Block) -> Vec<Hash32> {
    if parts_of(block) <= 1 {
        return Vec::new();
    }
    (0..parts_of(block)).map(|j| part_sidecar_digest(block, j)).collect()
}

/// ⭐⭐ SOLSTICE SC8 R5 (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md 'SC8 R3' order) — a WIDE block's whole-lane root (the tag lane, the
/// locator filing, the pair lane) under the switch: ONE domain-separated hash over its parts' sidecar digests (each binds its part's
/// slices of all three, `part_sidecar_digest`), so a node holding only some parts checks those parts against their digests and the
/// roots against the header's digests, and every node reaches the verdict a whole-block holder reaches (no split). A one-part block
/// keeps its flat roots. FORMAT (inside the Solstice upgrade). SCALE: k digests a header, k ≤ PARTS_CEILING.
#[must_use]
pub fn wide_lane_root(domain: &[u8], sidecars: &[Hash32]) -> Hash32 {
    let mut pre = b"MONEROUSD-SC8-WIDE-LANE-v1".to_vec();
    pre.extend_from_slice(&(domain.len() as u32).to_le_bytes());
    pre.extend_from_slice(domain);
    pre.extend_from_slice(&(sidecars.len() as u32).to_le_bytes());
    for d in sidecars {
        pre.extend_from_slice(d.as_bytes());
    }
    Hash32::hash(&pre)
}
/// ⭐ SC8 R6a — a wide block's per-part pair-lane DA roots (one a part, none for one part): each part's lane slice committed by the
/// WHIR DA (`da_whir::commitment_root`). `None` when a lane slice does not commit.
#[must_use]
pub fn part_da_roots_of(block: &Block) -> Option<Vec<Hash32>> {
    if parts_of(block) <= 1 {
        return Some(Vec::new());
    }
    // ⭐ SC8 g3: the producer's (whole) body only — a stripped body names the roots it does not hold from its header
    if !block.held_parts.is_empty() {
        return None;
    }
    (0..parts_of(block)).map(|j| part_pair(block, j).and_then(usdm_decider::da_whir::commitment_root).map(Hash32)).collect()
}

/// The three wide-lane domains.
pub const WIDE_TAGS: &[u8] = b"tags";
pub const WIDE_OLI: &[u8] = b"oli";
pub const WIDE_PAIR: &[u8] = b"pair";
/// Is `block` a WIDE block under the switch (its lanes rooted over its part sidecars)?
#[must_use]
pub fn wide_lanes(block: &Block) -> bool {
    crate::params::canon_live() && parts_of(block) > 1
}

/// ⭐⭐ SOLSTICE SC9 (A-F130) — IS EVERY PART PADDED TO `PART_PAYMENTS` SLOTS WITH THE DUMMY PAYMENT (`tree_ssa::dummy_payment`)? The
/// header then states slots, never a real count (`BlockHeader::solstice_part_counts` = `tree_ssa::padded_counts(k)`, `solstice_pay`
/// = 32k), the real counts ride the body (`Block::part_reals`), the producer proves each part over its reals then the dummy
/// (`node::prove_padded_parts`), and every holder recomputes the part ios the same way (`Node::solstice_block_parts`). Off until
/// the whole of SC9's piece 3 is built. FORMAT when it turns. ⭐ TURNED 2026-11-24 (lane speed5-b4): the dummy, the seeded epoch
/// trees, the body's real counts, the padded composer and plan, the holders' padded parts and the root tie are built (type-checked,
/// not run). Still open beside it: SC9b (the span proof's tree counts), SC9c (the payout list's shape), a quiet block's root.
pub const SC9_PADDING: bool = crate::chain_timing::PARTS_PADDED;

/// ⭐⭐ U1h-B8b — DO A WIDE BLOCK'S PAYOUTS RIDE ITS PARTS? Each part's own openings in its path (`PartPath::payouts`, stripped with
/// the part), the top alone block-wide (`Block::solstice_payouts`), each payout's note on its funding part's pair lane, and no
/// `Class::ProverPayout` object in the credit set (the payout is paid by its part's record, U1h-B8c). A node then receives the
/// payouts of the parts it holds only — never one a payment of the width. Read by the reach model
/// (`scratchpad/scope/build/perfect-chain.reach.py`) to place the payout bytes; the code above is the form, unconditionally.
pub const PAYOUTS_RIDE_PARTS: bool = true;

/// Is `block` a padded block (SC9)? ⭐⭐ SC9-PADS: a padded body is a TIED one (its parts' ties ride it, `Block::part_ties`).
#[must_use]
pub fn is_padded(block: &Block) -> bool {
    SC9_PADDING && crate::params::canon_live() && !block.part_ties.is_empty()
}

/// ⭐⭐ SC9-PADS — one carried part's tie data in a body: its listed leaves as canonical lanes — the paid merges' payout leaves (one
/// a paid merge of a full part, level order), then the producer fee note's leaf (SC9-PADS-FEES: the part's fees reach its producer
/// as a hidden note, `usdm_agg::pad_tie::producer_fee_leaf`). No count, no count commitment.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PartTieBody {
    pub leaves: Vec<[u32; 8]>,
}

/// ⭐⭐ SC9-PADS — a full part's SLOTS and the payout leaves its tie lists (one a paid merge of `tree_of(32)`), as the ledger crate
/// states them for the door; the node pins both equal to usdm-agg's (`pad::tests`, `tree_ssa::PART_PAYMENTS` and
/// `span_fold_ssa::tied_leaf_count`), so a change of the tree shape is red there the day it lands.
pub const PART_SLOTS: usize = 32;
pub const TIED_LEAVES: usize = 32;
/// The field's modulus (KoalaBear), for the door's canonical-lane check.
pub const LANE_P: u32 = 0x7F00_0001;

impl PartTieBody {
    /// Is every lane canonical and the leaf list a full part's?
    #[must_use]
    pub fn well_formed(&self) -> bool {
        self.leaves.len() == TIED_LEAVES && self.leaves.iter().all(|l| l.iter().all(|&x| x < LANE_P))
    }
}

/// ⭐⭐ SOLSTICE SC8 g3 — THE LANE EVERY CROSS-NODE ACCUMULATOR FOLDS (A_tip, the sparse and cover-conf accumulators, the recent-fold
/// ring, the fold base, its tally and its served pages): a WIDE block's header part sidecars (one 32-byte digest a part — the same
/// on every node whatever parts its body carries), any other block's tag lane. A per-shard reader (the canon step, the respend fold,
/// filing, the ledger door, the order book) reads the carried parts' own tags ([`part_tags`]), never this. Census S-FOLD-LANE.
/// SCALE: k digests a wide block. AI RESISTANT (b): a function of the header alone.
#[must_use]
pub fn fold_lane_of<'a>(h: &BlockHeader, lane: &'a [[u8; 32]]) -> std::borrow::Cow<'a, [[u8; 32]]> {
    // ⭐ SC8b 4e stage 3b: a header with no sidecar list folds its ONE sidecars root (`lane_sidecars`)
    if crate::params::canon_live() && header_wide(h) {
        std::borrow::Cow::Owned(lane_sidecars(h).iter().map(|d| d.0).collect())
    } else {
        std::borrow::Cow::Borrowed(lane)
    }
}

/// ⭐ SC8b 4e stage 3b — does this HEADER name a wide block (a sidecar list of more than one, or — the list gone — a sidecars root)?
#[must_use]
pub fn header_wide(h: &BlockHeader) -> bool {
    h.solstice_part_sidecars.len() > 1 || h.solstice_sidecars_root != Hash32::ZERO
}

/// ⭐ SC8b 4e stage 3b — a wide header's PART COUNT: its stated count, else its sidecar list's length (0 for a one-part header).
#[must_use]
pub fn header_parts(h: &BlockHeader) -> usize {
    if h.solstice_parts > 0 {
        h.solstice_parts as usize
    } else {
        h.solstice_part_sidecars.len()
    }
}

/// ⭐ SC8b 4e stage 3b — WHAT A WIDE HEADER'S LANES ARE ROOTED OVER (the tag, filing and pair lane roots, `wide_lane_root`) and what
/// the accumulators fold (`fold_lane_of`): its k sidecar digests while the list stands, else its ONE sidecars root, which commits
/// them all. The same on every node whatever parts its body carries. SCALE: k digests, then one.
#[must_use]
pub fn lane_sidecars(h: &BlockHeader) -> std::borrow::Cow<'_, [Hash32]> {
    // ⭐ SC8b stage 4: ROOT FIRST — a header that names a sidecars root is read by it alone (its producer's list, until the seal drops
    // it, never decides a lane root or the fold: every node folds what a peer that never saw the list folds)
    if h.solstice_sidecars_root != Hash32::ZERO {
        std::borrow::Cow::Owned(vec![h.solstice_sidecars_root])
    } else {
        std::borrow::Cow::Borrowed(&h.solstice_part_sidecars)
    }
}

/// ⭐ SC8b 4e stage 3b — is `digest` part `j`'s sidecar under this header: its list entry while the list stands, else a digest that
/// reaches the sidecars root along the carried path's `sidecar_merkle`. Never an unproven digest.
#[must_use]
pub fn sidecar_holds(h: &BlockHeader, j: usize, path: Option<&PartPath>, digest: &Hash32) -> bool {
    if h.solstice_sidecars_root == Hash32::ZERO {
        return h.solstice_part_sidecars.get(j) == Some(digest);
    }
    h.solstice_sidecars_root != Hash32::ZERO
        && j < header_parts(h)
        && path.is_some_and(|p| parts_root_holds(&h.solstice_sidecars_root, digest, j, &p.sidecar_merkle))
}

/// ⭐ SC8b 4e stage 3b — the carried path of part `j` in this body (by its position), if any.
#[must_use]
pub fn carried_path(block: &Block, j: usize) -> Option<&PartPath> {
    part_pos(block, j).and_then(|p| block.part_paths.get(p))
}

/// ⭐⭐ SC8b stage 4 — are a header's stated part counts DERIVABLE without its list (the padded form: k parts of `PART_PAYMENTS` slots
/// from `solstice_parts` and `solstice_pay`)? Such a list is a second encoding of what the header already states.
#[must_use]
pub fn counts_derivable(h: &BlockHeader) -> bool {
    !h.solstice_part_counts.is_empty() && {
        let bare = BlockHeader { solstice_part_counts: Vec::new(), ..h.clone() };
        stated_part_counts(&bare) == h.solstice_part_counts
    }
}

/// ⭐⭐ SC8b stage 4 — does a header under a PARTS ROOT still carry a k-sized list (a part io, ledger io, DA root, body commitment or
/// sidecar list, or derivable counts)? One consensus object has one encoding: the door refuses such a header.
#[must_use]
pub fn carries_part_lists(h: &BlockHeader) -> bool {
    h.solstice_parts_root != Hash32::ZERO
        && (!h.solstice_part_ios.is_empty()
            || !h.solstice_part_ledger_ios.is_empty()
            || !h.solstice_part_da_roots.is_empty()
            || !h.solstice_part_bodies.is_empty()
            || !h.solstice_part_sidecars.is_empty()
            || counts_derivable(h))
}

/// [`fold_lane_of`] of a block.
#[must_use]
pub fn fold_lane(block: &Block) -> std::borrow::Cow<'_, [[u8; 32]]> {
    fold_lane_of(&block.header, &block.nullifier_proof.padded_tags)
}

/// ⭐⭐ SOLSTICE SC8 g3 — a block's PART COUNT: the header's (its part sidecars) for a stripped body, else 1 + its further ledgers
/// (a whole body, before or after its header is sealed). The ONE width every reader takes (never `1 + solstice_ledgers.len()`).
#[must_use]
pub fn parts_of(block: &Block) -> usize {
    if block.held_parts.is_empty() {
        1 + block.solstice_ledgers.len()
    } else if block.header.solstice_parts > 0 {
        block.header.solstice_parts as usize // ⭐ SC8b 4e: the header's stated count
    } else {
        block.header.solstice_part_sidecars.len().max(1)
    }
}

/// ⭐ SC8 g3 — is this body whole (every part carried)?
#[must_use]
pub fn is_whole(block: &Block) -> bool {
    block.held_parts.is_empty()
}

/// ⭐ SC8 g3 — part `j`'s POSITION among this body's carried parts (`None` when it is not carried or past the width).
#[must_use]
pub fn part_pos(block: &Block, j: usize) -> Option<usize> {
    if j >= parts_of(block) {
        return None;
    }
    if block.held_parts.is_empty() {
        Some(j)
    } else {
        block.held_parts.iter().position(|&p| p as usize == j)
    }
}

/// ⭐ SC8 g3 — does this body carry part `j`?
#[must_use]
pub fn holds_part(block: &Block, j: usize) -> bool {
    part_pos(block, j).is_some()
}

/// ⭐ SC8 g3 — the parts this body carries, in order.
#[must_use]
pub fn held_part_list(block: &Block) -> Vec<usize> {
    if block.held_parts.is_empty() {
        (0..parts_of(block)).collect()
    } else {
        block.held_parts.iter().map(|&p| p as usize).collect()
    }
}

/// ⭐ SC8 g3 — part `j`'s spend-tag slice (`BLOCK_FIXED_NULLIFIER_COUNT` tags), when carried. A ONE-part block's whole lane.
#[must_use]
pub fn part_tags(block: &Block, j: usize) -> Option<&[[u8; 32]]> {
    let p = part_pos(block, j)?;
    if parts_of(block) == 1 {
        return Some(&block.nullifier_proof.padded_tags);
    }
    let w = crate::cover::BLOCK_FIXED_NULLIFIER_COUNT;
    block.nullifier_proof.padded_tags.get(w * p..w * (p + 1))
}

/// ⭐ SC8 g3 — part `j`'s locator filing slice (`OLI_TAGS_PADDED_BYTES`), when carried. A ONE-part block's whole filing.
#[must_use]
pub fn part_oli(block: &Block, j: usize) -> Option<&[u8]> {
    let p = part_pos(block, j)?;
    if parts_of(block) == 1 {
        return Some(&block.oli_tags);
    }
    let w = OLI_TAGS_PADDED_BYTES;
    // a slice past the filing's end reads empty (`part_sidecar_digest`'s rule)
    Some(block.oli_tags.get(w * p..(w * (p + 1)).min(block.oli_tags.len())).unwrap_or(&[]))
}

/// ⭐ SC8 g3 — part `j`'s pair lane (`PAIR_LANE_BYTES`), when carried.
#[must_use]
pub fn part_pair(block: &Block, j: usize) -> Option<&[u8]> {
    let p = part_pos(block, j)?;
    let w = crate::cover::PAIR_LANE_BYTES;
    block.pair_notes.get(w * p..w * (p + 1))
}

/// ⭐ SC8 g3 — part `j`'s ledger (part 0 the block's note transition, part j ≥ 1 its further ledger), when carried.
#[must_use]
pub fn part_ledger(block: &Block, j: usize) -> Option<&crate::note_transition::NoteTransition> {
    let p = part_pos(block, j)?;
    if j == 0 {
        block.note_transition.as_ref()
    } else {
        block.solstice_ledgers.get(p.checked_sub(1)?)
    }
}

/// ⭐ SC8 g3 — the range of `tx_bodies` that is part `j`'s, by the header's part counts over the CARRIED parts in order (a body
/// without stated counts is one part: every body). `None` when part `j` is not carried or the counts do not cover the bodies.
#[must_use]
pub fn part_body_range(block: &Block, j: usize) -> Option<core::ops::Range<usize>> {
    let counts = &block.header.solstice_part_counts;
    if counts.is_empty() && block.part_ties.is_empty() {
        return (j == 0).then(|| 0..block.tx_bodies.len());
    }
    holds_part(block, j).then_some(())?;
    let mut at = 0usize;
    for q in held_part_list(block) {
        let c = part_real_count(block, q)?;
        if q == j {
            return (at + c <= block.tx_bodies.len()).then_some(at..at + c);
        }
        at += c;
    }
    None
}

/// ⭐⭐ SC9-PADS — the number of body ENTRIES carried part `j` holds: its header count, which under the pads is its SLOTS (a tied
/// body carries every slot, reals then pads), so no reader of a body learns a real count from it. `None` for a part not carried.
/// ⭐⭐ OBJ-ROOM: part 0 of a block with held slots carries its slots LESS them (`BlockHeader::solstice_held`: the held slots are the
/// dummy and have no body); `None` when the header holds more than the part's slots.
#[must_use]
pub fn part_real_count(block: &Block, j: usize) -> Option<usize> {
    part_pos(block, j)?;
    let c = block_part_counts(&block.header).get(j).copied().or_else(|| (parts_of(block) == 1).then_some(block.tx_bodies.len()))?;
    if j == 0 {
        c.checked_sub(block.header.solstice_held as usize)
    } else {
        Some(c)
    }
}

/// ⭐⭐ OBJ-ROOM — part 0's held slots by the header (0 for any block that holds none).
#[must_use]
pub fn tied_held(h: &BlockHeader) -> usize {
    h.solstice_held as usize
}

/// ⭐⭐ SOLSTICE SC8 g3 — THE STRIP: `block` carrying only the parts `keep` names among those it carries (part 0 always), in the
/// compact layout [`Block::held_parts`] describes. `None` for a body whose part slices or counts do not have their shape (never a
/// guessed strip). A one-part block, or a strip that keeps every carried part, is the body as it is.
#[must_use]
pub fn strip_to_parts(block: &Block, keep: &dyn Fn(usize) -> bool) -> Option<Block> {
    let k = parts_of(block);
    if k <= 1 {
        return Some(block.clone());
    }
    let have = held_part_list(block);
    let want: Vec<usize> = have.iter().copied().filter(|&j| j == 0 || keep(j)).collect();
    if want.len() == have.len() {
        return Some(block.clone());
    }
    let mut out = Block {
        nullifier_proof: NfBlockProof { padded_tags: Vec::new(), ..block.nullifier_proof.clone() },
        oli_tags: Vec::new(),
        pair_notes: Vec::new(),
        solstice_ledgers: Vec::new(),
        tx_bodies: Vec::new(),
        held_parts: want.iter().map(|&j| j as u32).collect(),
        // ⭐ SC8b: the kept parts' paths, by their new positions (a whole body's paths are one a part)
        part_paths: if block.part_paths.len() == have.len() {
            want.iter().filter_map(|&j| have.iter().position(|&q| q == j).and_then(|p| block.part_paths.get(p).cloned())).collect()
        } else {
            Vec::new()
        },
        // ⭐⭐ SC9-PADS: the kept parts' ties (by their new positions)
        part_ties: if block.part_ties.len() == have.len() {
            want.iter().filter_map(|&j| have.iter().position(|&q| q == j).and_then(|p| block.part_ties.get(p).cloned())).collect()
        } else {
            Vec::new()
        },
        ..block.clone()
    };
    // a stripped body names its width by its header: a whole body's header must already name it
    if header_parts(&block.header) != k {
        return None; // ⭐ SC8b 4e stage 3b: the header's stated width (its list's, while it stands)
    }
    for &j in &want {
        out.nullifier_proof.padded_tags.extend_from_slice(part_tags(block, j)?);
        out.oli_tags.extend_from_slice(part_oli(block, j)?);
        out.pair_notes.extend_from_slice(part_pair(block, j)?);
        if j > 0 {
            out.solstice_ledgers.push(part_ledger(block, j)?.clone());
        }
        if let Some(r) = part_body_range(block, j) {
            out.tx_bodies.extend_from_slice(&block.tx_bodies[r]);
        }
    }
    Some(out)
}

/// ⭐⭐ SOLSTICE SC8b step 4 — ONE PART's HEADER TUPLE as a Merkle leaf: its subtree io, its slot ledger io, its pair-lane DA root, its
/// body commitment and its sidecar digest (the five values a wide header lists today, one a part), domain-separated by blake3. A
/// header constant in k commits these through [`parts_root`]; a part carries its tuple and [`parts_root_path`]'s siblings.
#[must_use]
pub fn part_tuple_leaf(io: &Hash32, ledger_io: &Hash32, da_root: &Hash32, bodies: &Hash32, sidecar: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new_derive_key("MUSD/sc8b/part-tuple/v1");
    for x in [io, ledger_io, da_root, bodies, sidecar] {
        h.update(x.as_bytes());
    }
    Hash32(*h.finalize().as_bytes())
}

fn parts_node(l: &Hash32, r: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new_derive_key("MUSD/sc8b/parts-node/v1");
    h.update(l.as_bytes());
    h.update(r.as_bytes());
    Hash32(*h.finalize().as_bytes())
}

/// ⭐ SC8b step 4 — THE PARTS ROOT over a wide block's part tuples (`part_tuple_leaf`, in part order): a binary Merkle tree whose odd
/// tail is promoted unchanged (the count is bound by the header's part counts, so no duplicate-last ambiguity). `Hash32::ZERO` for none.
/// SCALE: one hash in the header for any k.
#[must_use]
pub fn parts_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return Hash32::ZERO;
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level.chunks(2).map(|c| if c.len() == 2 { parts_node(&c[0], &c[1]) } else { c[0] }).collect();
    }
    level[0]
}

/// ⭐ SC8b step 4 — part `j`'s Merkle path to [`parts_root`]: at each level its sibling (`None` where its node is an odd tail,
/// promoted). `None` past the leaves. SCALE: O(log₂ k) hashes a carried part.
#[must_use]
pub fn parts_root_path(leaves: &[Hash32], j: usize) -> Option<Vec<Option<Hash32>>> {
    if j >= leaves.len() {
        return None;
    }
    let (mut level, mut idx) = (leaves.to_vec(), j);
    let mut out = Vec::new();
    while level.len() > 1 {
        out.push(level.get(idx ^ 1).copied().filter(|_| (idx ^ 1) < level.len()));
        level = level.chunks(2).map(|c| if c.len() == 2 { parts_node(&c[0], &c[1]) } else { c[0] }).collect();
        idx /= 2;
    }
    Some(out)
}

/// ⭐ SC8b step 4 — does part `j`'s leaf reach `root` along `path` (its side at each level read from `j`'s bits)?
#[must_use]
pub fn parts_root_holds(root: &Hash32, leaf: &Hash32, j: usize, path: &[Option<Hash32>]) -> bool {
    let (mut cur, mut idx) = (*leaf, j);
    for sib in path {
        cur = match sib {
            Some(s) if idx % 2 == 1 => parts_node(s, &cur),
            Some(s) => parts_node(&cur, s),
            None => cur,
        };
        idx /= 2;
    }
    cur == *root
}

/// ⭐⭐ SC8b step 4d — part `j`'s header TUPLE when a carried path PROVES it against the header's parts root (`parts_root_holds` over
/// `part_tuple_leaf` of the tuple); `None` without a path, a parts root, or a tuple that does not reach it. The readers take a part's
/// value from the header's list while the list stands, else from this — never from an unproven tuple.
#[must_use]
pub fn proven_tuple(header: &BlockHeader, j: usize, path: Option<&PartPath>) -> Option<[Hash32; 5]> {
    let p = path?;
    if header.solstice_parts_root == Hash32::ZERO {
        return None;
    }
    let t = &p.tuple;
    let leaf = part_tuple_leaf(&t[0], &t[1], &t[2], &t[3], &t[4]);
    parts_root_holds(&header.solstice_parts_root, &leaf, j, &p.merkle).then_some(p.tuple)
}

/// ⭐ SC8b 4e stage 3b — WHICH LEVELS of part `j`'s path to a k-leaf `parts_root` hold a sibling (`false`: an odd tail, promoted): a
/// function of (k, j) alone, so a path travels as its siblings only and its shape is the reader's own.
#[must_use]
pub fn parts_path_shape(k: usize, j: usize) -> Vec<bool> {
    let (mut n, mut idx, mut out) = (k, j, Vec::new());
    while n > 1 {
        out.push((idx ^ 1) < n);
        n = n.div_ceil(2);
        idx /= 2;
    }
    out
}

/// ⭐ SC8b 4e stage 3b — a part's TUPLE PROOF as a flat hash list (its five tuple values, then the siblings of its path to the parts
/// root, in level order): what a part-lane sample answer carries when the header lists no DA root (`Node::apply_da_chunk_resp`).
#[must_use]
pub fn tuple_proof_flat(path: &PartPath) -> Vec<Hash32> {
    path.tuple.iter().copied().chain(path.merkle.iter().flatten().copied()).collect()
}

/// ⭐ SC8b 4e stage 3b — part `j`'s DA root from a flat tuple proof, only when its tuple reaches `parts_root` along a path of the
/// shape a k-part header gives part j (`parts_path_shape`). `None` for any other list.
#[must_use]
pub fn da_root_from_tuple_proof(parts_root: &Hash32, k: usize, j: usize, flat: &[Hash32]) -> Option<Hash32> {
    if j >= k || *parts_root == Hash32::ZERO {
        return None;
    }
    let shape = parts_path_shape(k, j);
    let sibs = shape.iter().filter(|&&s| s).count();
    if flat.len() != 5 + sibs {
        return None;
    }
    let t = [flat[0], flat[1], flat[2], flat[3], flat[4]];
    let mut it = flat[5..].iter();
    let path: Vec<Option<Hash32>> = shape.iter().map(|&s| if s { it.next().copied() } else { None }).collect();
    let leaf = part_tuple_leaf(&t[0], &t[1], &t[2], &t[3], &t[4]);
    parts_root_holds(parts_root, &leaf, j, &path).then_some(t[2])
}

/// ⭐ SC8b step 4d — part `j`'s header value `which` (0 io, 1 ledger io, 2 DA root, 3 body commitment, 4 sidecar): the header's list
/// entry while it stands, else the carried path's proven tuple.
#[must_use]
pub fn part_value(list: &[Hash32], j: usize, which: usize, tuple: Option<&[Hash32; 5]>) -> Option<Hash32> {
    list.get(j).copied().or_else(|| tuple.map(|t| t[which]))
}

#[cfg(test)]
mod sc8b_parts_root_tests {
    use super::*;

    /// ⭐ SC8b 4e stage 3b — for every k ≤ 33 and every part: a part's sidecar reaches the header's sidecars root by its path and its
    /// tuple proof names its DA root to the parts root; a changed digest, a changed tuple value, another part's index, a dropped or an
    /// extra sibling are each refused (a header with its list gone never takes an unproven value).
    #[test]
    fn sc8b_sidecar_path_and_tuple_proof_hold_and_every_tamper_is_refused() {
        let h = |x: u64| Hash32::hash(&x.to_le_bytes());
        for k in 2..=33usize {
            let digests: Vec<Hash32> = (0..k as u64).map(|j| h(900 + j)).collect();
            let tuples: Vec<[Hash32; 5]> = (0..k as u64).map(|j| [h(j), h(100 + j), h(200 + j), h(300 + j), h(900 + j)]).collect();
            let leaves: Vec<Hash32> = tuples.iter().map(|t| part_tuple_leaf(&t[0], &t[1], &t[2], &t[3], &t[4])).collect();
            let mut hd = genesis_header();
            hd.solstice_parts = k as u32;
            hd.solstice_parts_root = parts_root(&leaves);
            hd.solstice_sidecars_root = parts_root(&digests);
            assert!(header_wide(&hd) && header_parts(&hd) == k && lane_sidecars(&hd).as_ref() == [hd.solstice_sidecars_root]);
            for j in 0..k {
                let path = PartPath {
                    tuple: tuples[j],
                    merkle: parts_root_path(&leaves, j).unwrap(),
                    sidecar_merkle: parts_root_path(&digests, j).unwrap(),
                    ..Default::default()
                };
                assert_eq!(parts_path_shape(k, j), path.merkle.iter().map(Option::is_some).collect::<Vec<_>>(), "k {k} j {j}");
                assert!(sidecar_holds(&hd, j, Some(&path), &digests[j]), "k {k} j {j}");
                assert!(!sidecar_holds(&hd, j, Some(&path), &h(7)), "a changed digest, k {k} j {j}");
                assert!(!sidecar_holds(&hd, j, None, &digests[j]), "no path, k {k} j {j}");
                assert!(!sidecar_holds(&hd, (j + 1) % k, Some(&path), &digests[j]), "another index, k {k} j {j}");
                let flat = tuple_proof_flat(&path);
                assert_eq!(da_root_from_tuple_proof(&hd.solstice_parts_root, k, j, &flat), Some(tuples[j][2]), "k {k} j {j}");
                for w in 0..5 {
                    let mut bad = flat.clone();
                    // A constant replacement matched the original at j=11, w=0.
                    bad[w].0[0] ^= 1;
                    assert_ne!(bad[w], flat[w]);
                    assert_eq!(da_root_from_tuple_proof(&hd.solstice_parts_root, k, j, &bad), None, "tuple value {w}, k {k} j {j}");
                }
                assert_eq!(da_root_from_tuple_proof(&hd.solstice_parts_root, k, (j + 1) % k, &flat), None, "another index, k {k} j {j}");
                if flat.len() > 5 {
                    assert_eq!(da_root_from_tuple_proof(&hd.solstice_parts_root, k, j, &flat[..flat.len() - 1]), None, "a dropped sibling");
                }
                let mut extra = flat.clone();
                extra.push(h(12));
                assert_eq!(da_root_from_tuple_proof(&hd.solstice_parts_root, k, j, &extra), None, "an extra sibling, k {k} j {j}");
            }
        }
    }

    /// ⭐ SC8b step 4 — every part's tuple reaches the parts root along its path, for every k ≤ 33; a changed field, a wrong index or a
    /// dropped sibling does not.
    #[test]
    fn sc8b_every_part_tuple_reaches_the_parts_root_and_a_changed_one_does_not() {
        let h = |x: u64| Hash32::hash(&x.to_le_bytes());
        for k in 1..=33u64 {
            let leaves: Vec<Hash32> = (0..k).map(|j| part_tuple_leaf(&h(j), &h(100 + j), &h(200 + j), &h(300 + j), &h(400 + j))).collect();
            let root = parts_root(&leaves);
            for j in 0..k as usize {
                let path = parts_root_path(&leaves, j).expect("a path");
                assert!(parts_root_holds(&root, &leaves[j], j, &path), "⛔ part {j} of {k} does not reach its root");
                let moved = part_tuple_leaf(&h(j as u64), &h(100 + j as u64), &h(999), &h(300 + j as u64), &h(400 + j as u64));
                assert!(!parts_root_holds(&root, &moved, j, &path), "⛔ a changed DA root reached the root");
                if k > 1 {
                    assert!(!parts_root_holds(&root, &leaves[j], (j + 1) % k as usize, &path) || leaves[j] == leaves[(j + 1) % k as usize], "⛔ a wrong index reached the root");
                }
            }
        }
    }
}

/// ⭐ SC8b — one carried part's recombination path (`Block::part_paths`): its steps `(sibling io, right child, payout)` as eight u32
/// lanes each, the ledger merge's payout, and its slot ledger's steps in the ledger tree `(sibling io, right child)` (unpaid).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartPath {
    pub steps: Vec<(Option<[u32; 8]>, bool, [u32; 8])>,
    pub top: [u32; 8],
    pub ledger: Vec<(Option<[u32; 8]>, bool)>,
    /// ⭐ SC8b step 4c — the part's header tuple (`part_tuple_leaf`'s five values: subtree io, ledger io, DA root, body commitment,
    /// sidecar) and its Merkle path to the header's parts root (`parts_root_path`), sealed by `Block::seal_parts_root`.
    #[serde(default)]
    pub tuple: [Hash32; 5],
    #[serde(default)]
    pub merkle: Vec<Option<Hash32>>,
    /// ⭐ SC8b 4e stage 3b — the part's sidecar digest's Merkle path to the header's sidecars root (`parts_root_path` over the k
    /// digests), sealed by `Block::seal_sidecars_root`.
    #[serde(default)]
    pub sidecar_merkle: Vec<Option<Hash32>>,
    /// ⭐⭐ U1h-B8b — THE PART's OWN PAYOUT OPENINGS: its in-part paid merges' (`tree_ssa::split_payout_indices`, level order; c − 1
    /// for a part of c slots, a zero entry an unclaimed merge), or empty when the part names none. They ride the part (stripped with
    /// it), so a node holds the openings of its held parts only — never one a payment of the block's width. Not bound into the id:
    /// the part's subtree io absorbs them (`span_fold_ssa::part_io`), and that io is the part's tuple under the header's parts root,
    /// so a moved opening refuses the part (`Node::solstice_root_recombines`). The block's top payout is `top` above, and the body's
    /// `Block::solstice_payouts` names it once. FORMAT (Solstice). SCALE: ≤ `PART_PAYMENTS` − 1 × 32 B a carried part.
    #[serde(default)]
    pub payouts: Vec<[u8; 32]>,
}

/// ⭐⭐ SOLSTICE SC8 g5 — ONE PART of a wide block, as a part fetch carries it: its tag slice, filing slice, pair lane, ledger (part
/// j ≥ 1) and payment bodies. Checked by [`merge_part`] against the header's sidecar for the part before it is kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartBody {
    pub part: u32,
    pub tags: Vec<[u8; 32]>,
    pub oli: Vec<u8>,
    pub pair: Vec<u8>,
    pub ledger: Option<crate::note_transition::NoteTransition>,
    pub bodies: Vec<Vec<u8>>,
    /// ⭐ SC8b — the part's recombination path (`Block::part_paths`), when the serving body carries one.
    #[serde(default)]
    pub path: Option<PartPath>,
    /// ⭐⭐ SC9-PADS — the part's tie data (`Block::part_ties`), when the serving body is tied.
    #[serde(default)]
    pub tie: Option<PartTieBody>,
}

/// ⭐ SC8 g5 — part `j` of `block` as a fetch answers it (`None` when the body does not carry it, or for part 0, which every node
/// holds).
#[must_use]
pub fn part_body_of(block: &Block, j: usize) -> Option<PartBody> {
    if j == 0 || parts_of(block) <= 1 {
        return None;
    }
    Some(PartBody {
        part: j as u32,
        tags: part_tags(block, j)?.to_vec(),
        oli: part_oli(block, j)?.to_vec(),
        pair: part_pair(block, j)?.to_vec(),
        ledger: Some(part_ledger(block, j)?.clone()),
        bodies: block.tx_bodies.get(part_body_range(block, j)?)?.to_vec(),
        path: part_pos(block, j).and_then(|p| block.part_paths.get(p).cloned()),
        tie: part_pos(block, j).and_then(|p| block.part_ties.get(p).cloned()),
    })
}

/// ⭐⭐ SC8 g5 — take a fetched part into a stripped body: kept only when its slices hash to the header's sidecar for that part, its
/// pair lane to the header's part DA root, and its bodies number the header's count for it. `false` (nothing changed) otherwise, or
/// when the body already carries it. A whole body never changes.
pub fn merge_part(block: &mut Block, got: PartBody) -> bool {
    let j = got.part as usize;
    let k = parts_of(block);
    if block.held_parts.is_empty() || j == 0 || j >= k || holds_part(block, j) {
        return false;
    }
    let tw = crate::cover::BLOCK_FIXED_NULLIFIER_COUNT;
    // ⭐ SC8b 4d: the part's header values from the header's lists while they stand, else its path's tuple proven to the parts root
    let tuple = proven_tuple(&block.header, j, got.path.as_ref());
    let bodies_c = part_value(&block.header.solstice_part_bodies, j, 3, tuple.as_ref());
    // ⭐ SC9: the part's bodies are the ones the header commits for it (their count is theirs: the header states slots)
    let bodies_ok = bodies_c.is_some_and(|c| Hash32(tx_bodies_commit(block.cover_key.as_ref(), &got.bodies)) == c)
        || (bodies_c.is_none() && got.bodies.len() == block_part_counts(&block.header).get(j).copied().unwrap_or(0));
    if got.tags.len() != tw
        || got.pair.len() != crate::cover::PAIR_LANE_BYTES
        || got.oli.len() != OLI_TAGS_PADDED_BYTES
        || got.ledger.is_none()
        || !bodies_ok
        || part_value(&block.header.solstice_part_da_roots, j, 2, tuple.as_ref())
            != usdm_decider::da_whir::commitment_root(&got.pair).map(Hash32)
    {
        return false;
    }
    // the part's position among the carried ones after the merge
    let p = block.held_parts.iter().position(|&q| q as usize > j).unwrap_or(block.held_parts.len());
    let mut held = block.held_parts.clone();
    held.insert(p, j as u32);
    let mut out = Block { held_parts: held, ..block.clone() };
    let at_tags = tw * p;
    out.nullifier_proof.padded_tags.splice(at_tags..at_tags, got.tags.iter().copied());
    // the filing: every part of a wide block files exactly `OLI_TAGS_PADDED_BYTES` (`uniform_ledger_filing`, 256 records)
    let ow = OLI_TAGS_PADDED_BYTES;
    if out.oli_tags.len() != ow * block.held_parts.len() {
        return false;
    }
    out.oli_tags.splice(ow * p..ow * p, got.oli.iter().copied());
    let pw = crate::cover::PAIR_LANE_BYTES;
    out.pair_notes.splice(pw * p..pw * p, got.pair.iter().copied());
    let Some(ledger) = got.ledger.clone() else { return false };
    out.solstice_ledgers.insert(p - 1, ledger);
    // the bodies: before part j's range go the carried parts below j
    let at_bodies: usize = block.held_parts.iter().filter(|&&q| (q as usize) < j).filter_map(|&q| part_real_count(block, q as usize)).sum();
    out.tx_bodies.splice(at_bodies..at_bodies, got.bodies.iter().cloned());
    if !block.part_ties.is_empty() {
        let Some(tie) = got.tie.clone() else { return false }; // ⭐⭐ SC9-PADS: a tied body's fetched part brings its tie
        out.part_ties.insert(p, tie);
    }
    // ⭐ SC8b: its path, by its position (a body's paths are one a carried part, or none)
    if !block.part_paths.is_empty() {
        let Some(path) = got.path.clone() else { return false };
        out.part_paths.insert(p, path);
    }
    if Some(part_sidecar_digest(&out, j)) != part_value(&block.header.solstice_part_sidecars, j, 4, tuple.as_ref())
        || !sidecar_holds(&block.header, j, got.path.as_ref(), &part_sidecar_digest(&out, j))
    {
        return false;
    }
    *block = out;
    true
}


pub fn nullifier_tags_root_of(tags: &[[u8; 32]]) -> Hash32 {
    let mut buf = Vec::with_capacity(tags.len() * 32);
    for t in tags {
        buf.extend_from_slice(t);
    }
    Hash32::hash(&buf)
}

/// THE ONE definition of a carried DA sidecar's commitment — used by the producer to SET
/// [`BlockHeader::oli_tags_root`] / [`BlockHeader::account_targets_root`] and by every verifier to CHECK
/// them, so producer and verifier can never drift. Both sidecars are already flat `Vec<u8>` wire payloads,
/// so the commitment is `blake3(bytes)` exactly as `output_notes_root` is; an absent sidecar commits
/// `blake3("")`, which is a real value and not a skip — an empty carry is a claim like any other.
pub fn da_sidecar_root_of(bytes: &[u8]) -> Hash32 {
    Hash32::hash(bytes)
}

/// ⭐⭐⭐ THE NOTE PAYLOAD'S COMMITMENT IS A CHUNK-MERKLE ROOT, NOT A FLAT HASH — AND THAT IS WHAT MAKES
/// A SHARE POSSIBLE AT ALL.
///
/// Every other sidecar is small and stays `blake3(bytes)`. `output_notes` is the bulk — 1,153 bytes per
/// real note, the one payload that grows — and a flat hash can only be checked by whoever holds the WHOLE
/// thing. That single property is why `da_mem` holds whole records on every node, why `src/da.rs` (the
/// chunk/merkle/sample primitive) has had ZERO CALLERS since it was written, and why a dozen comments
/// across this tree describe note ciphertexts as *"peer-sampled DA (#27 DAS)"* while the node is in fact
/// an implicit full archive.
///
/// A chunk-merkle root changes exactly one thing, and it is the thing that matters: **a node can hold a
/// SUBSET of the chunks and still prove each one it holds.** That is the precondition for erasure-coded
/// shares, for coordinate-assigned shards, and for a node whose stored bytes do not track the network's
/// total data. Nothing downstream of it is possible without it.
///
/// ⛔ THE EMPTY CASE KEEPS THE OLD SENTINEL, DELIBERATELY. `output_notes_root == Hash32::hash(&[])` is
/// how six separate call sites ask *"was this block IDLE?"* — `regenerate_idle_record` leans on it, and
/// `da::commit(&[])` would answer with the merkle root of one zero chunk instead. The sentinel is part of
/// the consensus meaning of the field, not an implementation detail of the hash.
///
/// ⛔ THIS IS A CONSENSUS CHANGE: the header binds this root and the block id folds the header, so every
/// note-carrying block gets a new id. It rides the §AG re-genesis rather than adding a second one.
///
/// ⭐⭐⭐ G1-DA — ONE COMMITMENT, THE BLOB SHAPE (borrowed: EIP-4844 — a blob is a FIXED width, its unused tail
/// zero-padded, and the commitment is over the whole fixed blob). The root is the chunk-merkle of the RAW carried
/// notes zero-padded to [`DA_NOTES_BLOB_BYTES`], so it always commits [`crate::node::Node::da_record_chunk_count`]
/// chunks: a sampler that holds no byte of the record knows the shape from the protocol, and the holder serves
/// chunks of the SAME bytes ([`da_notes_commit_of`]). MEASURED before (scratchpad/night/pin-g1d-da-20261023.log):
/// the holder served the assembled 256-slot cover record while the header committed the raw bytes, so no honest
/// answer ever verified (bf9755d1 ≠ c0fad7d3). The assembled form cannot be the commitment: its cover is seeded by
/// the record address, which is derived from the block id, which folds this root.
/// cons: one 295,168-byte zero-padded buffer + blake3 per call on a note-carrying block (~0.1–0.3 ms; idle blocks
/// keep the sentinel and pay nothing); no wire, disk or state change.
#[must_use]
pub fn da_notes_root_of(bytes: &[u8]) -> Hash32 {
    if bytes.is_empty() {
        return Hash32::hash(&[]); // the IDLE sentinel — unchanged, and load-bearing
    }
    // ⭐ PERFECT-CHAIN B6 (docs/PERFECT-CHAIN-B6-DA-WHIR-DEEP-AUDIT-20261123.md) — THE ROOT IS THE WHIR COMMITMENT of the payload
    // padded to the blob width (`usdm_decider::da_whir::commitment_root`), the value the block's `da_bundle` proves close to
    // a codeword, so a sample means the payload is recoverable. FORMAT. Memoized: the fold, graft and admission ask it of
    // the same payload many times. O1-FOOTPRINT-REVIEWED: at most DA_ROOT_MEMO entries (64 B each), evicted oldest first.
    let key = *blake3::hash(bytes).as_bytes();
    if let Some(r) = da_root_memo_get(&key) {
        return r;
    }
    DA_ROOT_COMPUTES.with(|c| c.set(c.get().saturating_add(1)));
    let r = Hash32(usdm_decider::da_whir::commitment_root(&da_notes_blob(bytes)).expect("the padded blob commits"));
    da_root_memo_put(key, r);
    r
}

thread_local! {
    /// ⛔ A-F213I — how many WHIR roots THIS thread computed (memo misses of [`da_notes_root_of`]): the off-lock warm's pin reads
    /// it to see that the runtime's thread computed none under its lock. One counter a thread; it decides nothing.
    static DA_ROOT_COMPUTES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// ⛔ A-F213I — the WHIR roots this thread has computed so far ([`da_notes_root_of`]'s memo misses on it).
#[must_use]
pub fn da_root_computes_on_this_thread() -> u64 {
    DA_ROOT_COMPUTES.with(std::cell::Cell::get)
}

/// ⛔ A-F213I — TEST BUILDS ONLY: empty the root memo, so a pin sees which thread computes a root its fixture already computed.
#[cfg(test)]
pub fn da_root_memo_clear_for_test() {
    let mut m = da_root_memo().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    m.0.clear();
    m.1.clear();
}

/// ⭐ B6 piece 1 (docs/PERFECT-CHAIN-B6-DA-WHIR-DEEP-AUDIT-20261123.md, layer 8) — the bytes of a unit after its 32-byte front.
pub const DA_UNIT_BODY_BYTES: usize = crate::cover::PQ_NOTE_BYTES - 32;
/// The committed message's fronts prefix (`usdm_decider::da_whir::FRONTS_SEGMENT_BYTES`): the 256 slots' fronts, then the
/// real count as a u16, zero to the end.
pub const DA_FRONTS_SEGMENT_BYTES: usize = usdm_decider::da_whir::FRONTS_SEGMENT_BYTES;
/// The laid-out message's width: the fronts prefix, then 256 unit bodies.
pub const DA_LAID_BLOB_BYTES: usize = DA_FRONTS_SEGMENT_BYTES + crate::cover::BLOCK_FIXED_NOTE_COUNT * DA_UNIT_BODY_BYTES;
const _: () = assert!(crate::cover::BLOCK_FIXED_NOTE_COUNT * 32 + 2 <= DA_FRONTS_SEGMENT_BYTES, "the fronts and the count fit the prefix");

/// ⭐ B6 piece 1 — THE FRONTS SEGMENT of a payload: unit i's 32-byte front at `32·i`, the unit count as a u16 at `32·256`,
/// zeros to [`DA_FRONTS_SEGMENT_BYTES`]. A pure function of the payload; the prefix of [`da_notes_blob`].
#[must_use]
pub fn da_fronts_segment(bytes: &[u8]) -> Vec<u8> {
    let units: Vec<&[u8]> = bytes.chunks(crate::cover::PQ_NOTE_BYTES).take(crate::cover::BLOCK_FIXED_NOTE_COUNT).collect();
    let mut seg = vec![0u8; DA_FRONTS_SEGMENT_BYTES];
    for (i, u) in units.iter().enumerate() {
        let f = u.len().min(32);
        seg[32 * i..32 * i + f].copy_from_slice(&u[..f]);
    }
    let at = 32 * crate::cover::BLOCK_FIXED_NOTE_COUNT;
    seg[at..at + 2].copy_from_slice(&(units.len() as u16).to_le_bytes());
    seg
}

/// The fronts a segment states: its count (≤ 256, else `None`) of 32-byte fronts.
#[must_use]
pub fn da_fronts_of_segment(seg: &[u8]) -> Option<Vec<[u8; 32]>> {
    let at = 32 * crate::cover::BLOCK_FIXED_NOTE_COUNT;
    if seg.len() != DA_FRONTS_SEGMENT_BYTES {
        return None;
    }
    let k = u16::from_le_bytes([seg[at], seg[at + 1]]) as usize;
    if k > crate::cover::BLOCK_FIXED_NOTE_COUNT || seg[at + 2..].iter().any(|&b| b != 0) || seg[32 * k..at].iter().any(|&b| b != 0) {
        return None; // one encoding: past the count every byte is zero
    }
    Some((0..k).map(|i| seg[32 * i..32 * i + 32].try_into().expect("32 bytes")).collect())
}

/// ⭐ B6 — the payload as the DA commitment reads it (FORMAT, layer 8): the fronts segment, then each unit's remaining
/// [`DA_UNIT_BODY_BYTES`] in order, zero-padded to [`DA_LAID_BLOB_BYTES`]. So the first `2^FRONTS_VARS` words of the
/// committed message are the fronts, and a node holding only them checks them against the header root
/// (`da_whir::verify_fronts`). [`da_unlay`] is its inverse.
#[must_use]
pub fn da_notes_blob(bytes: &[u8]) -> Vec<u8> {
    let mut blob = da_fronts_segment(bytes);
    blob.reserve(DA_LAID_BLOB_BYTES - DA_FRONTS_SEGMENT_BYTES);
    for u in bytes.chunks(crate::cover::PQ_NOTE_BYTES).take(crate::cover::BLOCK_FIXED_NOTE_COUNT) {
        let mut body = [0u8; DA_UNIT_BODY_BYTES];
        if u.len() > 32 {
            body[..u.len() - 32].copy_from_slice(&u[32..]);
        }
        blob.extend_from_slice(&body);
    }
    blob.resize(DA_LAID_BLOB_BYTES, 0);
    blob
}

/// ⭐ B6 piece 4 — THE INVERSE OF [`da_notes_blob`]: the payload a laid-out message carries (its count of whole units), or
/// `None` for a message that is not one layout's (a count past 256, a nonzero byte past it). A reconstructed message is
/// therefore the payload whose root the header commits, or nothing.
#[must_use]
pub fn da_unlay(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() != DA_LAID_BLOB_BYTES {
        return None;
    }
    let fronts = da_fronts_of_segment(&blob[..DA_FRONTS_SEGMENT_BYTES])?;
    let bodies = &blob[DA_FRONTS_SEGMENT_BYTES..];
    if bodies[fronts.len() * DA_UNIT_BODY_BYTES..].iter().any(|&b| b != 0) {
        return None;
    }
    let mut out = Vec::with_capacity(fronts.len() * crate::cover::PQ_NOTE_BYTES);
    for (i, f) in fronts.iter().enumerate() {
        out.extend_from_slice(f);
        out.extend_from_slice(&bodies[i * DA_UNIT_BODY_BYTES..(i + 1) * DA_UNIT_BODY_BYTES]);
    }
    Some(out)
}

/// ⭐ B6 piece 1 — WHAT A BLOCK CARRIES FOR ITS LEAVES (`Block::da_fronts`): the fronts segment, then the header seed's 32
/// bytes (`spend_frontier::leaf_to_cm_bytes`). Node routes only, beside the cover key it is derived under; empty for an
/// empty payload. cons: 12,320 B a block in the gossip envelope (the payload it travels beside is 295,168 B).
#[must_use]
pub fn da_fronts_of(bytes: &[u8], key: &crate::cover::CoverKey) -> Vec<u8> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut v = da_fronts_segment(bytes);
    v.extend_from_slice(&crate::spend_frontier::leaf_to_cm_bytes(crate::cover::header_seed(bytes, key)));
    v
}

/// ⛔ B6 FIX (lane speed5-b4, 2026-11-23, netsim join red on 6f441363): A BLOCK'S FRONTS ARE A FUNCTION OF ITS PAYLOAD AND KEY,
/// so a block that holds both never travels or is judged without them. MEASURED: `Block::da_fronts` is serde-skipped and two
/// stores that keep a body beside its key (`block_window`'s side fields, the DSYNC carry's sidecars) did not keep it, so every
/// re-encode of a held block (relay, page, by-id serve, re-feed) carried a key and no fronts and peers refused it
/// `DaFrontsInvalid` — 2,289 refusals in one launch sim, four joiners and a seed stuck on a SHELL whose body no door admitted.
/// THE ONE rule, used by both envelopes and the admission check: the carried fronts, else the ones the held payload derives,
/// else none (a custody-only node carries its own). No new state; no byte on any store.
/// cons: one fronts derivation (256 front reads + one seed hash) per encode or check of such a block, microseconds.
#[must_use]
pub fn fronts_or_derived(block: &Block) -> std::borrow::Cow<'_, [u8]> {
    if !block.da_fronts.is_empty() || block.output_notes.is_empty() {
        return std::borrow::Cow::Borrowed(&block.da_fronts);
    }
    match &block.cover_key {
        Some(k) => std::borrow::Cow::Owned(da_fronts_of(&block.output_notes, k)),
        None => std::borrow::Cow::Borrowed(&block.da_fronts),
    }
}

/// The two parts of a carried [`da_fronts_of`]: the segment and the seed. `None` for any other length or a seed past the field.
#[must_use]
pub fn da_fronts_parts(carried: &[u8]) -> Option<(&[u8], crate::spend_frontier::Digest4)> {
    if carried.len() != DA_FRONTS_SEGMENT_BYTES + 32 {
        return None;
    }
    let (seg, seed) = carried.split_at(DA_FRONTS_SEGMENT_BYTES);
    Some((seg, crate::spend_frontier::cm_bytes_to_root(seed.try_into().ok()?)?))
}

/// ⭐ B6 piece 1 — ADMISSION OF A BLOCK'S CARRIED FRONTS, with no payload: the segment is the one the header root commits
/// (`da_whir::verify_fronts` against the block's bundle) and the seed is the one the header commits
/// (`P(HEADER_SEED_DOMAIN, seed) = cover_seed_commit`, on a block that carries a ledger; a block without one commits ZERO and
/// its seed is bound only through its holders). §9.6: (1) the block's PoW; (2) the bundle's fronts claim and the seed's
/// Poseidon commit; (3) no value: it states what the root already commits; (4) none (a statement about the header);
/// (5) one blake3 of 12 KB, 4,096 multiply-adds and the bundle's verify; (6) parity with `da_bundle_admits`; (7) constant a
/// block; (8) (a) proofs.
#[must_use]
pub fn da_fronts_admit(header: &BlockHeader, bundle: &[u8], carried: &[u8]) -> bool {
    if header.output_notes_root == Hash32::hash(&[]) {
        return carried.is_empty();
    }
    let Some((seg, seed)) = da_fronts_parts(carried) else { return false };
    if da_fronts_of_segment(seg).is_none() || !usdm_decider::da_whir::verify_fronts(bundle, da_nvars(), &[], seg) {
        return false;
    }
    header.cover_seed_commit == Hash32::ZERO || header.cover_seed_commit == cover_seed_commit_of(seed)
}

/// ⭐ B6 — the bound on the root memo: a constant, several times the records a node judges.
pub const DA_ROOT_MEMO: usize = 4096;

fn da_root_memo() -> &'static std::sync::Mutex<(std::collections::HashMap<[u8; 32], Hash32>, std::collections::VecDeque<[u8; 32]>)> {
    static M: std::sync::OnceLock<std::sync::Mutex<(std::collections::HashMap<[u8; 32], Hash32>, std::collections::VecDeque<[u8; 32]>)>> = std::sync::OnceLock::new();
    M.get_or_init(|| std::sync::Mutex::new((std::collections::HashMap::new(), std::collections::VecDeque::new())))
}

fn da_root_memo_get(k: &[u8; 32]) -> Option<Hash32> {
    da_root_memo().lock().unwrap_or_else(std::sync::PoisonError::into_inner).0.get(k).copied()
}

/// ⛔ A-F213L — whether [`da_notes_root_of`] of `bytes` is a memo hit now (the runtime warms a miss off its lock first). Decides
/// nothing about the bytes: the root, wherever it is computed, is the one the comparison reads.
#[must_use]
pub fn da_root_memoized(bytes: &[u8]) -> bool {
    bytes.is_empty() || da_root_memo_get(blake3::hash(bytes).as_bytes()).is_some()
}

fn da_root_memo_put(k: [u8; 32], r: Hash32) {
    let mut m = da_root_memo().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if m.0.insert(k, r).is_none() {
        m.1.push_back(k);
    }
    while m.1.len() > DA_ROOT_MEMO {
        if let Some(o) = m.1.pop_front() {
            m.0.remove(&o);
        }
    }
}

/// ⭐ B6 — the producer's bundle for a payload (`usdm_decider::da_whir::prove` over the padded blob); empty for an empty
/// payload (the idle sentinel root carries none). MEASURED 214 ms, 119,759 B.
#[must_use]
pub fn da_bundle_of(bytes: &[u8]) -> Vec<u8> {
    if bytes.is_empty() {
        return Vec::new();
    }
    usdm_decider::da_whir::prove(&da_notes_blob(bytes), &[]).unwrap_or_default()
}

/// The WHIR arity of the padded blob (a constant of the blob width).
#[must_use]
pub fn da_nvars() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| usdm_decider::da_whir::encode(&vec![0u8; DA_LAID_BLOB_BYTES]).0)
}

/// ⭐ B6 — ADMISSION OF A BLOCK'S BUNDLE against its header root, with NO payload: the idle root carries no bundle; any
/// other root is the bundle's commitment root at the blob's arity and the bundle's proximity proof verifies (4.1 ms).
#[must_use]
pub fn da_bundle_admits(root: &Hash32, bundle: &[u8]) -> bool {
    if *root == Hash32::hash(&[]) {
        return bundle.is_empty();
    }
    usdm_decider::da_whir::bundle_root(bundle) == Some((da_nvars(), root.0)) && usdm_decider::da_whir::verify(bundle, da_nvars(), &[])
}

/// The fixed DA blob width of a block's note payload: the 256-slot cover shape. A body wider than this is refused
/// ([`crate::consensus::ConsensusError::OutputNotesOverWidth`]) — otherwise its tail would sit past every
/// sampler's index range, committed yet never probed.
pub const DA_NOTES_BLOB_BYTES: usize = crate::cover::BLOCK_FIXED_NOTE_COUNT * crate::cover::PQ_NOTE_BYTES;

/// The chunk commitment behind [`da_notes_root_of`] — THE ONE the producer seals, every verifier checks and every
/// holder serves pieces of. Raw carried notes, zero-padded to [`DA_NOTES_BLOB_BYTES`].
#[must_use]
pub fn da_notes_commit_of(bytes: &[u8]) -> crate::da::DaCommit {
    let mut blob = bytes.to_vec();
    if blob.len() < DA_NOTES_BLOB_BYTES {
        blob.resize(DA_NOTES_BLOB_BYTES, 0);
    }
    crate::da::commit(&blob)
}

impl BlockHeader {
    /// The canonical, deterministic, length-prefixed encoding of every header field in a fixed order —
    /// the exact bytes [`Self::id`] hashes AND the #73 PQ-PoUW preimage grinds over (it folds `nonce`
    /// + `pow_bind = H(pi)`, so a valid PoUW hash requires both the grind and the non-outsourceable
    /// spend-key proof). Any tamper (including reordering parents) changes these bytes.
    pub fn preimage(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(320);
        b.extend_from_slice(&self.version.to_le_bytes());
        b.extend_from_slice(&(self.parents.len() as u32).to_le_bytes());
        for p in &self.parents {
            b.extend_from_slice(p.as_bytes());
        }
        b.extend_from_slice(&self.timestamp.to_le_bytes());
        b.extend_from_slice(&self.nonce.to_le_bytes());
        b.extend_from_slice(&self.work.to_le_bytes());
        b.extend_from_slice(self.pow_bind.as_bytes());
        b.extend_from_slice(self.tx_merkle_root.as_bytes());
        b.extend_from_slice(self.frontier_root.as_bytes());
        b.extend_from_slice(self.nullifier_root.as_bytes());
        b.extend_from_slice(&self.chain_acc);
        b.extend_from_slice(self.miner_commitment.as_bytes());
        b.extend_from_slice(self.account_root.as_bytes());
        b.extend_from_slice(self.output_notes_root.as_bytes());
        // DB-165: the constant-width note carrier binds UNCONDITIONALLY, exactly like every root above
        // it. A relay that stripped or swapped the carrier would otherwise keep the block id while
        // changing which notes the block commits — the precise hole header binding exists to close.
        b.extend_from_slice(self.note_commitments_root.as_bytes());
        b.extend_from_slice(self.nullifier_tags_root.as_bytes());
        // P4′a — the two findability sidecars. A note nobody can LOCATE is a note nobody can spend, so these
        // belong in the id for the same reason `output_notes_root` does: a stripped sidecar must produce a
        // DIFFERENT block, not a quietly poorer one.
        b.extend_from_slice(self.oli_tags_root.as_bytes());
        b.extend_from_slice(self.account_targets_root.as_bytes());
        // The deletion sidecar binds UNCONDITIONALLY, exactly like every root above it — a conditional
        // fold ("only when non-zero") would let a relay zero the root, strip the sidecar and keep the
        // id, which is the precise hole header binding exists to close.
        // The bond sidecar binds UNCONDITIONALLY for the same reason: a stripped bond set must be a
        // DIFFERENT block, never a quietly finality-blind one.
        b.extend_from_slice(self.bond_set_root.as_bytes());
        // The directory sidecar binds UNCONDITIONALLY, exactly like every root above it — a stripped or
        // swapped @username/group registration must produce a DIFFERENT block, never a quietly divergent
        // directory (the same soundness the disk-cache design could not give).
        b.extend_from_slice(self.dir_set_root.as_bytes());
        // The letter sidecar binds UNCONDITIONALLY too — a stripped or swapped letter-commitment set must be
        // a DIFFERENT block, so a relay can never quietly drop a private message's anchor while keeping the id.
        b.extend_from_slice(self.letter_set_root.as_bytes());
        b.extend_from_slice(self.tag_evidence_root.as_bytes());
        b.extend_from_slice(self.level_root.as_bytes());
        b.extend_from_slice(&self.fold_ordinal.to_le_bytes());
        b.extend_from_slice(self.fold_commit.as_bytes());
        b.extend_from_slice(&self.band_ordinal.to_le_bytes());
        b.extend_from_slice(self.band_commit.as_bytes());
        // The CREDIT sidecar binds UNCONDITIONALLY, and it is the one root where a conditional fold would
        // be self-defeating: it carries the evidence that this block's non-spend notes were authorised, so
        // a relay able to append to it could excuse any note it liked. A stripped or extended credit set
        // must be a DIFFERENT block.
        b.extend_from_slice(self.credit_set_root.as_bytes());
        // DB-223: the carried transitions bind UNCONDITIONALLY too — a stripped or replaced §BA / membership
        // justification must be a DIFFERENT block, never a copy that keeps this id.
        b.extend_from_slice(self.transitions_root.as_bytes());
        // The AMM sidecar binds UNCONDITIONALLY as well: a settlement MOVES VALUE, so a relay that strips
        // or substitutes a settlement must produce a different block rather than a chain whose pools
        // quietly disagree between nodes.
        // cons: none — 32 B per header, which is f(fixed constants): it does not grow with pools, with
        // settlements, or with height. Arithmetic: a block already carries 256 × 1153 B ≈ 295 KB of note
        // payload, so this root is ~0.011% of a block, and headers are not retained (the node keeps an
        // O(1) frontier, `blocks_in_memory` ≪ `blocks`), so it adds ZERO permanent state.
        // §RF-3: the header-seed commitment binds UNCONDITIONALLY (a block without a ledger commits ZERO, never a skip).
        b.extend_from_slice(self.cover_seed_commit.as_bytes());
        // §RF-3: the member ledger's ring anchor binds UNCONDITIONALLY too (ZERO when no member ledger, never a skip).
        b.extend_from_slice(self.member_ring_commit.as_bytes());
        // ⭐ SOLSTICE V2: the block's events digest and its carried span proof bind UNCONDITIONALLY (ZERO only before a fold
        // proof exists for the block, never a skip).
        // ⛔⛔ SH5c F22 (2026-11-29; BORROWED: Ethereum appends a header field to the hashed encoding only from its fork on — EIP-1559's
        // base fee, EIP-4895's withdrawals root — so every pre-fork header keeps the id it was mined with). MEASURED run 8b: the Solstice
        // binary appended its seventeen fields to EVERY header, so the pre-Solstice genesis hashed to a different id and the handoff refused
        // the bridge nodes' state as "a foreign chain" (this binary's genesis 00e06a4d… against the checkpoint's 7dc2b320…). The section
        // enters the id only when a Solstice field is set, behind its own domain tag: a pre-Solstice header (every Solstice field at its
        // default, `legacy_v76::BlockHeaderV76::up`) hashes exactly as the release that mined it; a header that sets any Solstice field binds
        // all of them; adding or stripping one changes the id.
        if !self.solstice_fields_are_default() {
            let mut sec: Vec<u8> = Vec::with_capacity(256);
            sec.extend_from_slice(self.solstice_root.as_bytes());
            sec.extend_from_slice(&self.solstice_pay.to_le_bytes());
            sec.extend_from_slice(self.solstice_objects.as_bytes());
            sec.extend_from_slice(&self.solstice_ledger_bind.to_le_bytes());
            sec.extend_from_slice(self.pair_notes_root.as_bytes()); // ⭐ D6′: the pair lane, unconditionally
        // ⭐ SC5 (b): the part ios, counted (an empty list is 4 zero bytes, one encoding)
            sec.extend_from_slice(&(self.solstice_part_ios.len() as u32).to_le_bytes());
            for io in &self.solstice_part_ios {
                sec.extend_from_slice(io.as_bytes());
            }
        // ⭐ SC8 R6a: the part pair-lane DA roots, counted
            sec.extend_from_slice(&(self.solstice_part_da_roots.len() as u32).to_le_bytes());
            for r in &self.solstice_part_da_roots {
                sec.extend_from_slice(r.as_bytes());
            }
        // ⭐ SC8 g3: the part body commitments, counted
            sec.extend_from_slice(&(self.solstice_part_bodies.len() as u32).to_le_bytes());
            for r in &self.solstice_part_bodies {
                sec.extend_from_slice(r.as_bytes());
            }
        // ⭐ SC8 R3: the part ledger ios, counted (an empty list is 4 zero bytes, one encoding)
        // ⭐ SC8b step 4: the parts root and the ledger-tree io, unconditionally (ZERO for a one-part block, one encoding)
            sec.extend_from_slice(self.solstice_parts_root.as_bytes());
            sec.extend_from_slice(&self.solstice_parts.to_le_bytes()); // ⭐ SC8b 4e: the part count, stated once
            sec.extend_from_slice(self.solstice_ledger_tree_io.as_bytes());
            sec.extend_from_slice(self.solstice_sidecars_root.as_bytes()); // ⭐ SC8b 4e stage 3b: the sidecars root (ZERO at one part)
            sec.extend_from_slice(&(self.solstice_part_ledger_ios.len() as u32).to_le_bytes());
            for io in &self.solstice_part_ledger_ios {
                sec.extend_from_slice(io.as_bytes());
            }
            sec.extend_from_slice(&self.solstice_spacing_ms.to_le_bytes()); // ⭐ SC8
            sec.extend_from_slice(&(self.solstice_part_sidecars.len() as u32).to_le_bytes()); // ⭐ SC8-g1, counted
            for d in &self.solstice_part_sidecars {
                sec.extend_from_slice(d.as_bytes());
            }
            sec.extend_from_slice(&(self.solstice_part_counts.len() as u32).to_le_bytes()); // ⭐ SC3p, counted
            for c in &self.solstice_part_counts {
                sec.extend_from_slice(&c.to_le_bytes());
            }
        // ⭐⭐ OBJ-ROOM: tagged and only when set, after the last counted list (the preimage's end is unambiguous)
            if self.solstice_held != 0 {
                sec.extend_from_slice(b"HELD");
                sec.extend_from_slice(&self.solstice_held.to_le_bytes());
            }
            b.extend_from_slice(b"MUSD/solstice-header/v1");
            b.extend_from_slice(&sec);
        }
        b
    }

    /// The block id: blake3 over [`Self::preimage`]. Any tamper changes the id.
    pub fn id(&self) -> BlockId {
        Hash32::hash(&self.preimage())
    }

    /// Every Solstice header field at its default — the shape of every header the release before Solstice 1.0 mined (F22).
    #[must_use]
    pub fn solstice_fields_are_default(&self) -> bool {
        self.solstice_root == Default::default()
            && self.solstice_pay == 0
            && self.solstice_objects == Default::default()
            && self.solstice_ledger_bind == 0
            && self.pair_notes_root == Default::default()
            && self.solstice_part_ios.is_empty()
            && self.solstice_part_ledger_ios.is_empty()
            && self.solstice_parts_root == Default::default()
            && self.solstice_parts == 0
            && self.solstice_ledger_tree_io == Default::default()
            && self.solstice_sidecars_root == Default::default()
            && self.solstice_part_da_roots.is_empty()
            && self.solstice_part_bodies.is_empty()
            && self.solstice_spacing_ms == 0
            && self.solstice_part_sidecars.is_empty()
            && self.solstice_part_counts.is_empty()
            && self.solstice_held == 0
    }

    /// A header with no parents is the genesis block (the single root of the DAG).
    pub fn is_genesis(&self) -> bool {
        self.parents.is_empty()
    }
}

/// A block = its header + the ids of the PQ txs it includes. The tx BODIES live in the mempool /
/// validium DA; the header's `tx_merkle_root` commits to exactly this ordered id list, so a node
/// verifies inclusion without holding the bodies (validium).
/// ⭐⭐⭐ THE CANONICAL GENESIS BLOCK — HEADER **AND** BODY, ONE DEFINITION.
///
/// [`genesis_header`] already existed and every caller used it, but the BODY stayed hand-rolled at each
/// call site, so every new `Block` field silently broke whichever callers were not compiled that day.
///
/// ⛔ MEASURED TWICE ON THE SAME FILE. `tests/psm_bridge_e2e.rs` carries its own note that it "stopped
/// compiling the moment those landed" when `account_root … del_set_root` were added — fixed then by
/// adopting `genesis_header()` for the header. On 2026-09-17 it was found broken AGAIN, this time on the
/// body: `error[E0063]: missing field 'credit_set'`, added by §BA/§BB on 2026-09-15. **It had not
/// compiled, and therefore had not run, for two days** — and because that suite is gated behind
/// `--features bridge-test-oracle`, an ordinary `cargo test` never built it and nothing said so.
///
/// ⭐ A TEST THAT EXISTS IS NOT A TEST THAT RUNS. That suite is the ONLY end-to-end coverage of the real
/// USDm mint door, so for two days the peg's deposit gate, threshold, replay and conservation defences
/// were credited to a binary that did not exist. Adding a field to `Block` must never again be able to
/// silently retire it.
pub fn genesis_block() -> Block {
    genesis_block_with_header(genesis_header())
}

/// The canonical genesis block for a NAMED NETWORK — the same body, bound to that network's header.
///
/// ⛔ THE WALLET NEEDED THIS AND DID NOT HAVE IT, so it hand-rolled the body and fell behind. MEASURED
/// 2026-09-17: `monerousd-wallet-v2` did not COMPILE against the live node —
/// `error[E0560]: struct Block has no field named 'settlement'`, a field replaced by `note_transition` in
/// §CB on 2026-09-15. The wallet had been broken for two days and nothing said so, because the node's
/// `cargo test` never builds the wallet tree. Identical rot to `tests/psm_bridge_e2e.rs`, in a second
/// tree: **a hand-rolled copy of a consensus struct is a clock that starts running the moment it is
/// written.** The fork-detector this feeds computes the chain id a node must agree with, so a wallet
/// building a shape the node no longer produces reports a fork that does not exist.
pub fn genesis_block_for_network(prefix: &[u8]) -> Block {
    genesis_block_with_header(genesis_header_for_network(prefix))
}

fn genesis_block_with_header(header: BlockHeader) -> Block {
    Block {
        header,
        tx_ids: Vec::new(),
        pow_proof: Vec::new(),
        output_notes: Vec::new(),
        cover_key: None,
        wide_objects: Vec::new(),
        tx_bodies: Vec::new(),
        agg_tables: Vec::new(),
        solstice_object_items: Vec::new(),
        solstice_payouts: Vec::new(),
        pair_notes: Vec::new(),
        oli_tags: Vec::new(),
        account_targets: Vec::new(),
        note_commitments: Vec::new(),
        bond_set: Vec::new(),
        note_transition: None,
        cover_transition: None,
        member_transition: None,
        nullifier_proof: NfBlockProof::default(),
        dir_set: Vec::new(),
        letter_set: Vec::new(),
        tag_evidence: Vec::new(),
        credit_set: Vec::new(),
        da_bundle: Vec::new(),
        da_fronts: Vec::new(),
        held_parts: Vec::new(),
        part_paths: Vec::new(),
        part_ties: Vec::new(),
        solstice_ledgers: Vec::new(),
    }
}

/// ⭐ SOLSTICE V2-g + A-F125 — one framed object as the fold reads it: its OWN tags (`chain_object::object_own_nullifiers`) and the
/// commitments of the notes its carriage credits (`chain_object::carriage_note_refs`'s cms), in carried order. Plain, so every
/// door binds it to `header.solstice_objects` without the credit key; a door that holds the key checks it equals the carried
/// objects' own ([`solstice_object_items_of`]).
/// SAFE AT SCALE: per object its own tags (a constant per class) and its notes (≤ the block's 256 note slots); nothing grows.
/// AI RESISTANT: (a) the span proof binds the list to the header; (b) its truth against the objects is the key-holding door's
/// equality check (V2-g2 moves each class's validity into the proof).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObjectItem {
    pub tags: Vec<[u8; 32]>,
    pub outputs: Vec<[u8; 32]>,
}

/// ⭐ A-F125 — THE ONE derivation of a block's object items from its carried objects (framed blobs, carried order): each object
/// with own tags or credited notes is one item; an object with neither is not an item (it neither spends nor credits). Used by
/// the producer and by the key-holding door, so an honest block always passes the check every peer applies.
#[must_use]
pub fn solstice_object_items_of(objects: &[Vec<u8>]) -> Vec<ObjectItem> {
    objects
        .iter()
        .filter_map(|b| {
            let tags = crate::chain_object::object_own_nullifiers(b).unwrap_or_default();
            let outputs: Vec<[u8; 32]> =
                crate::chain_object::carriage_note_refs(b).unwrap_or_default().into_iter().map(|(cm, _slot)| cm).collect();
            (!tags.is_empty() || !outputs.is_empty()).then_some(ObjectItem { tags, outputs })
        })
        .collect()
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct Block {
    pub header: BlockHeader,
    pub tx_ids: Vec<Hash32>,
    /// #73 non-outsourceable PoUW proof `pi` (witness, NOT in the id): the #142 hashless WHIR light-decider
    /// carrier (~45KB, retiring the old 4 MiB STARK) proving the miner holds the coinbase spend key opening
    /// `header.miner_commitment` (retired 2026-09-18: pinned to ZERO, the coinbase bind is gone). The
    /// header commits to it via `pow_bind = H(pi)`, so it cannot be swapped; consensus recomputes the
    /// challenge, verifies `pi`, and checks the PQ-PoUW target ([`crate::pow::verify_block_pow`]). Empty on
    /// genesis (no miner) and on a #29 DSYNC anchor (the tip is certified by the decider proof, not re-mined).
    #[serde(default)]
    #[serde(with = "crate::block::byte_field")]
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
    pub note_transition: Option<crate::note_transition::NoteTransition>,
    /// ⭐⭐⭐ THE CONSTANT-WIDTH HALF OF THE SAME JUSTIFICATION (DB-83). `note_transition` states
    /// single-input spends; this states every carried tag of every constant-width transaction, with the
    /// real-input count hidden by a witness selector. A block may carry either, both, or neither, and a
    /// peer judges each on its own — `verify_cover` yields the tags it ADMITS and nothing else.
    #[serde(default)]
    pub cover_transition: Option<crate::note_transition::CoverTransition>,
    /// ⭐⭐⭐ DB-223 — THE MEMBERSHIP TRANSITION ([`crate::member_transition`]): one aggregate over the block's spend
    /// inputs' member-path carriers (each proved by its WALLET over its own depth-64 path), plus the tuple list it
    /// stands over. It is the block path's evidence that every spend's input EXISTS under an anchor the door checks
    /// against its own ring — naming no record. Bound into the id by `BlockHeader::transitions_root` with the two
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
    /// [`Block::note_commitments`] — so §BA still holds ("a grafted block's notes must be justified by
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
    /// ⭐ SOLSTICE V2-g — each framed object's OWN tags, in carried order (one list an object): the fold's object items, in
    /// plain form so every door checks them against `header.solstice_objects` without the credit key, and every node and every
    /// span proof folds the same items. The tags turn public at the fold anyway (they enter the epoch tree); an object's kind
    /// and payload stay sealed in the credit set. Bound into the id through the header digest. RIDES THE HASHED BODY (no
    /// `skip`): it was once written between `agg_tables`' `#[serde(skip)]` and its field, so the skip fell on this list (never
    /// sent: every peer refused every object-carrying block, `Invalid(CreditSetNotCarriage)`) and `agg_tables` rode twice
    /// (census S-ATTR-SPLIT, `secure.py census_attr_split`).
    /// ⛔ A-F125 (lane speed5-b4, 2026-11-24) — AND THE NOTES IT CREDITS: each item is the object's own tags AND the
    /// commitments of the notes its carriage credits (`chain_object::carriage_note_refs`), so the span fold makes them LEAVES.
    /// MEASURED why (read `span_fold_ssa::events_of`: "no outputs: an object's value is its own door's", and `node/fold.rs` the
    /// canon step's leaves = `fold_block_native`'s winners' outputs): since V2-f a record's leaves were its PAYMENTS' outputs
    /// only, so under the switch no note an object credits (a peg-in's mint, a fill, a miner/prover payout, a SAT reward) had a
    /// leaf — the note sat in the payload and no spend of it could prove membership. One list, one derivation
    /// ([`solstice_object_items_of`]) for the producer and every door that holds the credit key.
    #[serde(default)]
    pub solstice_object_items: Vec<ObjectItem>,
    /// ⭐ V8 PROVER MARKET PIECE 3 — the block root's paid merges' payout OPENINGS in level order (`tree_ssa::paid_merges`, one a
    /// payment), in plain form: the block door recomputes the root's io from them and the statements (`Node::solstice_root_proves`)
    /// with no credit key, so the root proof binds them (a list moved by a relay refuses the block); the fold applies the sealed
    /// `Class::ProverPayout` objects only when their openings are exactly this list, in order. Empty: the root names no payout.
    /// RIDES THE HASHED BODY (no `skip`; census S-ATTR-SPLIT).
    #[serde(default)]
    pub solstice_payouts: Vec<[u8; 32]>,
    /// ⭐ SOLSTICE D6′ (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "D6′") — THE PAIR LANE: `cover::BLOCK_FIXED_PAIR_COUNT` slots of
    /// `faucet::PAIR_NOTE_BYTES` (cm ‖ enc ‖ vt under a pair secret: repeat payments, change, self and node-sealed notes), the
    /// REAL pair notes first and every other slot a cover (a canonical-digest front and pseudorandom bytes: a pair note is
    /// pseudorandom without its pair secret), then the node-only real count and locator tags — the one layout
    /// `cover::PAIR_LANE_BYTES` (step 3). A wallet is served the slots only. Bound by `header.pair_notes_root`. RIDES THE HASHED
    /// BODY (no `skip`; census S-ATTR-SPLIT).
    #[serde(default)]
    #[serde(with = "crate::block::byte_field")]
    pub pair_notes: Vec<u8>,
    /// ⭐ SOLSTICE V3 WIDTH D5 — a WIDE block's slot ledgers after its first (`note_transition` is ledger 0): ledger j states the
    /// rows of the block's j-th 32-payment part over lane slots 256j..256j+255 (`tree_ssa::ledger_parts(n)` ledgers in all, each
    /// today's slot-ledger circuit), all binding the block's one `output_notes_root`. Empty for a block of ≤ 32 payments (every
    /// block today). Bound by the ONE root: the block root's ledger slot is the ledger tree over their statements
    /// (`tree_ssa::ledger_tree_io`), so a list moved by a relay refuses the block at its root check. RIDES THE HASHED BODY (no
    /// `skip`; census S-ATTR-SPLIT). SCALE: ≤ 7 further ledgers a block (k ≤ 8), one proof each; no term in nodes or height.
    #[serde(default)]
    pub solstice_ledgers: Vec<crate::note_transition::NoteTransition>,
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
    #[serde(with = "crate::block::byte_field")]
    pub note_commitments: Vec<u8>,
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
    #[serde(with = "crate::block::byte_field")]
    pub oli_tags: Vec<u8>,
    /// ACCOUNT-INDEXED DA targets carried WITH the block: `note_cm(32) ‖ bucket(32) ‖ ek_len(2) ‖ ek` per
    /// output note.
    ///
    /// These reach the producing node on the tx submit, but a VERIFYING node only ever sees the block — so
    /// without carrying them, every peer folds a different account accumulator and files none of the notes,
    /// and a wallet on any node but the sender's gets an empty bucket. Measured exactly that way: the
    /// producer committed a live root while its peer still committed zero. Same lesson as the locator tags —
    /// anything the account map depends on must ride the block, never a submit-time side channel.
    #[serde(default)]
    #[serde(with = "crate::block::byte_field")]
    pub account_targets: Vec<u8>,
    /// ⭐⭐⭐ THE BLOCK'S UNSPENT-TREE DELETION SET — CARRIED, SO INGEST CAN APPLY ITS SPENDS.
    ///
    /// The fourth carrier in the family above, closing the last "a block must carry what applies it"
    /// gap: receives fold at ingest from the carried notes, but deletions derived ONLY from tx bodies
    /// (`PqTx::unspent_spends`) — bodies an ingesting peer does not hold under the constant-256 cover
    /// shape. Its unspent root could then only diverge from the producer's, and the by-record heal
    /// round-trip loses the 500ms race by construction (see [`BlockHeader::del_set_root`] for the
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
    /// (see [`BlockHeader::bond_set_root`] for the measured live failure).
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
    #[serde(with = "crate::block::byte_field")]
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
    #[serde(with = "crate::block::byte_field")]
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
    #[serde(with = "crate::block::byte_field")]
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
    #[serde(with = "crate::block::byte_field")]
    pub letter_set: Vec<u8>,
    /// ⭐ PRIVATE SHARDING §2.2 — one [`crate::nf_evidence::TagEvidence`] for every padded tag, in their order, cover tags too,
    /// so the list's length says nothing about real spends. Postcard. What lets a node decide a spend with no shard of the set.
    /// Dropped with the block's proofs below `WHOLE_KEEP`.
    /// cons: about 300 B per tag today and at most about 1.3 KB at 1e12 tags, in flight and in the proof-carrying window only.
    #[serde(default)]
    #[serde(with = "crate::block::byte_field")]
    pub tag_evidence: Vec<u8>,
    /// ⭐ PERFECT-CHAIN B6 (docs/PERFECT-CHAIN-B6-DA-WHIR-DEEP-AUDIT-20261123.md, layer 5) — THE DATA-AVAILABILITY BUNDLE: the
    /// WHIR proximity proof (`usdm_decider::da_whir::prove`) that the header's `output_notes_root` commits a codeword of a
    /// payload of the fixed blob width, so a node that samples a few positions learns the whole payload is recoverable.
    /// Empty for an empty payload (the idle sentinel root). Not bound into the id: a bundle proves a true statement about
    /// the header's root whichever block carries it, and a corrupted copy only fails admission (the next copy is asked).
    /// §9.6: (1) the block's own PoW; (2) `da_whir::verify` at admission and `root == bundle_root`; (3) no value; (4) none
    /// needed (a statement about the root); (5) one 4.1 ms verify (MEASURED); (6) parity: the root the producer seals is
    /// the one checked; (7) a constant (+119,759 B MEASURED) a block, no term in nodes or height; (8) (a) a proof.
    #[serde(default)]
    #[serde(with = "crate::block::byte_field")]
    pub da_bundle: Vec<u8>,
    /// ⭐⭐ SOLSTICE SC8 g3 (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC8 g3 + g5") — THE PARTS THIS BODY CARRIES: empty = every
    /// part (a whole body: the producer's block, a narrow block, every block while `chain_timing::PARTS_TO_CUSTODIANS` is off);
    /// otherwise the carried parts, strictly increasing, starting at 0 (every node holds shard 0). The per-part fields then hold
    /// those parts' slices only, in part order (`padded_tags`, `oli_tags`, `pair_notes`, `solstice_ledgers` for the held parts ≥ 1,
    /// `tx_bodies` cut by the header's `solstice_part_counts`); the width is the header's ([`parts_of`]). Every reader goes through
    /// the accessors ([`part_pos`], [`part_tags`], [`part_oli`], [`part_pair`], [`part_ledger`]). Not bound into the id: each carried
    /// part is checked against its header sidecar at the door, and the parts it does not carry are the root's (R3, R4, R6b).
    /// FORMAT (inside Solstice). SCALE: ≤ PARTS_CEILING entries, the held ones only.
    #[serde(default)]
    pub held_parts: Vec<u32>,
    /// ⭐⭐ SOLSTICE SC8b — the RECOMBINATION PATH of each part this body carries, by carried position (`held_part_list`): part j's
    /// steps to the parts' top and the ledger merge's payout (`span_fold_ssa::part_path`), and its slot ledger's path in the ledger
    /// tree (`span_fold_ssa::ledger_path`). With it a custodian ties the parts it holds to the header's root io holding log₂ k sibling
    /// ios, never all k. Not bound into the id: a path must recombine to the id-bound root io (a forged one is a sponge second
    /// preimage). Empty = the header's part ios are the tie (today's form). FORMAT (inside Solstice). SCALE: O(log k) a carried part.
    #[serde(default)]
    pub part_paths: Vec<PartPath>,
    /// ⭐⭐ SOLSTICE SC9-PADS — what each carried part's TIE states beside its slots (by carried position, `held_part_list`): its listed
/// payout leaves and its real count's commitment (`span_fold_ssa::TiedPart`), bound by the tie io inside the header's root io, so a
/// moved word refuses the block. It replaced the real counts (`part_reals`, which stated each part's count to every holder: audit
/// 'SC9 THE BODY STATES THE COUNT'); a tied body carries every one of a part's slots (reals then pads), so no holder reads a count.
/// Empty = a body made before the pads. FORMAT. SCALE: `tied_leaf_count` + 1 digests a carried part.
/// (was:) ⭐⭐ SOLSTICE SC9 — the REAL payment counts of the parts this body carries, by carried position (`held_part_list`); empty =
    /// the header's counts are the real ones (a body made before the padding). Under SC9 the header's counts are SLOTS (every part
    /// `PART_PAYMENTS`, real payments then the dummy, `tree_ssa::dummy_payment`), so no header states a real count; a holder of a
    /// part reads its count from its bodies, bound part by part by `BlockHeader::solstice_part_bodies` (`bodies_match_commit`).
    /// Not bound into the id. FORMAT. SCALE: one u32 a carried part.
    #[serde(default)]
    pub part_ties: Vec<PartTieBody>,
    /// ⭐ PERFECT-CHAIN B6 piece 1 (docs/PERFECT-CHAIN-B6-DA-WHIR-DEEP-AUDIT-20261123.md, layer 8) — THE LEAVES' INPUTS WITHOUT THE
    /// PAYLOAD: the fronts segment the header root commits and the header seed (`da_fronts_of`), checked at admission
    /// (`da_fronts_admit`: the bundle's fronts claim, the header's seed commit). A record's 256 leaves are a function of these
    /// alone (`Node::leaves_of_fronts`), so a node that keeps only its custody of the payload still folds. Like the cover key
    /// it is derived under, it travels node-to-node in the gossip envelope, never in the hashed block and never on a wallet
    /// route (it names the real count and the cover cells, which every node already learns from the reals it is sent).
    #[serde(skip)]
    pub da_fronts: Vec<u8>,
}

/// The root of an empty evidence list: a shell or anchor block carries none.
#[must_use]
pub fn empty_tag_evidence_root() -> Hash32 {
    da_sidecar_root_of(&[])
}

/// The sealed output-note blob size a bond LOCKS (output0 of a bonding tx) — the third field of each
/// [`Block::bond_set`] entry. ONE definition, shared by the producer that seals entries and every
/// ingester that parses them, so the two can never disagree on the entry stride.
pub const BOND_LOCKED_NOTE_BYTES: usize = 1153;
/// One [`Block::bond_set`] entry: validator_id 32 B + bond_amount 8 B + the locked output0 blob.
pub const BOND_SET_ENTRY_BYTES: usize = 32 + 8 + BOND_LOCKED_NOTE_BYTES;

/// §POLES — THE CONSTANT SHAPE FOR [`Block::bond_set`] AND [`Block::dir_set`].
///
/// Every non-genesis block carries exactly this many bytes in its bond_set and dir_set, cover-padded
/// from `block_cover_secret`, so the LENGTH no longer reads 0 B quiet / 6,094 B busy. ⛔ It does NOT hide
/// the COUNT: the real entries are public length-prefixed frames ahead of the `u32::MAX` sentinel, and
/// the keyless [`sidecar_real_len`] walk every ingester runs recovers them from the bytes alone
/// (`harness::privacy` measures it; the three sidecars stay FILED_OPEN). 16,384 B covers one full bond admission (measured 8,819 B: the mempool's membership tx +
/// the bond transition entry) plus headroom for a simultaneous unbond or equivocation in the same
/// block; a block whose real entries exceed it omits the padding (mass bond activity is a public
/// governance event, already visible through tx gossip). The parser's existing malformed-tail path
/// gracefully stops before the cover bytes. cons: 16,384 B per field × 2 fields × 2 blocks/s ≈
/// 5.5 GB/day transient gossip, each field consumed at graft and never retained.
pub const SIDECAR_PADDED_BYTES: usize = 16_384;

/// Cover-pad `sidecar` to exactly [`SIDECAR_PADDED_BYTES`] using `cover_key` as the XOF seed.
/// If the real entries already exceed the constant, the sidecar is left as-is (no padding added).
///
/// The first 4 cover bytes are `u32::MAX` in LE, which the length-prefixed parser reads as a frame
/// that exceeds the buffer — so it stops cleanly at the real/cover boundary with no spurious entries.
/// The remaining cover bytes are a `blake3` XOF stream keyed by `cover_key` and `domain`; the sentinel
/// itself marks the real/cover boundary in the clear, so the pad fixes the length, not the count.
pub fn pad_sidecar_to_constant(sidecar: &mut Vec<u8>, cover_key: &[u8; 32], domain: &[u8]) {
    if sidecar.len() + 4 >= SIDECAR_PADDED_BYTES {
        return;
    }
    sidecar.extend_from_slice(&u32::MAX.to_le_bytes());
    let mut h = blake3::Hasher::new_keyed(cover_key);
    h.update(domain);
    let mut xof = h.finalize_xof();
    let old_len = sidecar.len();
    sidecar.resize(SIDECAR_PADDED_BYTES, 0);
    xof.fill(&mut sidecar[old_len..]);
}

/// Byte offset where the real length-prefixed entries end in a padded sidecar.
/// The parser walks `u32 len` + `len bytes` frames; it stops when a frame's length is zero or
/// exceeds the remaining bytes (the sentinel `u32::MAX` written by [`pad_sidecar_to_constant`]).
pub fn sidecar_real_len(sidecar: &[u8]) -> usize {
    let mut off = 0usize;
    while off + 4 <= sidecar.len() {
        let len = u32::from_le_bytes(sidecar[off..off + 4].fixed()) as usize;
        if len == 0 || off + 4 + len > sidecar.len() {
            return off;
        }
        off += 4 + len;
    }
    off
}

/// Constant target for `oli_tags`: 256 entries × 80 B (`cm(32) || k(16) || h(32)`, A-F277) = 20,480 B.
/// Ledger blocks already produce exactly this from `uniform_ledger_filing`; non-ledger blocks
/// are padded by [`pad_oli_tags_to_constant`].
pub const OLI_TAGS_PADDED_BYTES: usize = 256 * crate::oli::FILING_REC; // 20,480

/// Pad `oli_tags` to [`OLI_TAGS_PADDED_BYTES`] with blake3 XOF bytes keyed from the block's
/// real output notes, so padding is secret-seeded and indistinguishable from real tag records.
/// Ingesting nodes skip the padding: random CMs do not match any note in the fixed payload.
pub fn pad_oli_tags_to_constant(tags: &mut Vec<u8>, real_notes: &[u8]) {
    if tags.len() >= OLI_TAGS_PADDED_BYTES {
        return;
    }
    let mut h = blake3::Hasher::new_derive_key("MUSD/oli-tags-cover/v1");
    h.update(real_notes);
    let mut xof = h.finalize_xof();
    let old_len = tags.len();
    tags.resize(OLI_TAGS_PADDED_BYTES, 0);
    xof.fill(&mut tags[old_len..]);
}

/// The block's O(1) nullifier transition certificate (Gap-3). `carrier` is the recursive WHIR proof that the
/// block's [`crate::cover::BLOCK_FIXED_NULLIFIER_COUNT`] ordered inserts advance `header.nullifier_root` → `post_root`;
/// an empty `carrier` means "none carried" (genesis / cover-only / DSYNC anchor). A verifier checks it in constant
/// time via `usdm_decider::nullifier_insert_air::verify_nullifier_block_carrier_bytes(carrier, pre, post, N)` — it
/// holds NO nullifier tree. TRUE constant size (the carrier is a fixed-param WHIR proof), honoring no-growth.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NfBlockProof {
    /// The Gap-3 recursive block carrier (`prove_nullifier_block_carrier_bytes`); empty = none carried.
    #[serde(with = "crate::block::byte_field")]
    pub carrier: Vec<u8>,
    /// The post-transition nullifier-acc root the carrier binds `header.nullifier_root` → (limb bytes).
    pub post_root: Hash32,
    /// ⭐ THE HEIGHT-1 BLOCK FOLD — the CONSTANT-size proof of this block's whole nullifier transition
    /// (`nf_sparse_air::prove_sparse_fold_height1_bytes`). MEASURED ~1,535 B and 0 ms to prove at the production
    /// 256 cover, and FLAT across a 16× nullifier-count change — versus the 32,372 B / 5,190 ms 256-row chain AIR,
    /// and versus CARRIED WITNESSES which are BANNED because they GROW with block count (64,704 B → 96,544 B in
    /// six blocks, [[feedback_never_carried_witnesses_wire]]). This is what a treeless node verifies in O(1) to
    /// adopt the transition holding NO tree. Empty = not carried (a node then simply has not adopted this
    /// transition yet — production and gossip are NEVER gated on it, so the chain cannot halt).
    #[serde(default)]
    #[serde(with = "crate::block::byte_field")]
    pub fold: Vec<u8>,
    /// ⭐⭐⭐ THE PUBLIC INPUT THE FOLD PROOF IS CHECKED AGAINST — CARRIED BY THE BLOCK, NOT LOOKED UP.
    ///
    /// `fold` proves this block's nullifier transition, but verifying it needs the padded tag set as a public
    /// input. That set used to be RECONSTRUCTED on each node from its OWN MEMPOOL (`nf_inputs_for(tx_ids)` →
    /// `pad_nullifiers_to_fixed`). A node that never pooled this block's txs reconstructed an EMPTY real set,
    /// padded to 256 pure decoys instead of the producer's reals-plus-decoys, and the fold could never reach
    /// the committed post-root — so the block parked permanently. MEASURED on the live binaries:
    /// `served_seq - nf_fold_seq` = 10,419 and 10,792, and rising — ten thousand accepted blocks that never
    /// entered the accumulator. A wallet names the endpoint of the stream it was served, so spenders named a
    /// base the node had never held: "the base this proof names is not an accumulator this chain ever held".
    ///
    /// A block must carry what is needed to APPLY it — Bitcoin and Kaspa get this for free because the block
    /// contains its spends. TxReq/TxResp cannot substitute: blocks land every ~500ms and a Tor round-trip per
    /// block loses that race by construction, which is why the gap only ever grew.
    ///
    /// SOUNDNESS: carrying this forges nothing. `adopt_sparse_via_block_fold` verifies `fold` AGAINST these
    /// tags and the committed `(pre_root → post_root)`, so a tampered list fails exactly as a tampered proof
    /// does and advances nothing.
    ///
    /// ⛔ NAME IS STALE, AND THE OLD DOC HERE WAS FALSE — corrected 2026-08-14 (privacy audit): since the
    /// 256-wide decoy retirement (`cover::block_nullifier_set` is the identity), this field carries the
    /// block's BARE REAL nullifier tags — its LENGTH equals the real spend count, so per-block spend
    /// volume is observable to anyone reading blocks. The previous doc claimed a "CONSTANT 256-entry
    /// secret-seeded cover set" that no longer exists (`pad_nullifiers_to_fixed` is retired), which is
    /// exactly the lying-doc class that produced a wrong audit verdict at `nullifier_count`. The volume
    /// hiding returns with the in-circuit nullifier redesign (the wire-fill primitives in cover.rs are its
    /// wire format); the two red nf_sparse privacy tests are its acceptance gate. Until then this doc
    /// states what the field IS, not what it once was.
    pub padded_tags: Vec<[u8; 32]>,

    /// ⭐⭐⭐ DB-154/LANE-2 — THE SPARSE POST ROOT, so the transition a treeless node verifies is
    /// SELF-CONTAINED.
    ///
    /// `header.sparse_root` commits the PRE state. Without the post, a verifier could only learn it from
    /// the NEXT block, so a node could never check a block on its own — and "verify the block in front of
    /// you" is the whole property a doubter spins up a node to see. 32 bytes, constant at any height.
    ///
    /// ZERO = this producer built no sparse carrier (it held no tree). Never gated on, exactly like
    /// `fold`: a treeless producer cannot halt the chain.
    #[serde(default)]
    pub sparse_post_root: Hash32,
    /// ⛔⛔⛔ ITS OWN FIELD, NOT `carrier`. `carrier` is the IMT/`nullifier_insert_air` proof and the
    /// ingest gate verifies it with that verifier against `header.nullifier_root` -> `post_root`. A
    /// SPARSE proof placed there is handed to the wrong verifier and EVERY produced block is refused —
    /// caught before it shipped, 2026-09-22. One field, one verifier, one meaning.
    ///
    /// Proves `header.sparse_root` -> `sparse_post_root` over this block's own `padded_tags`, so any
    /// node — holding a tree or not — checks the committed Merkle root for itself instead of taking
    /// the producer's word for it. Empty = this producer held no tree; never gated on.
    #[serde(default)]
    #[serde(with = "crate::block::byte_field")]
    pub sparse_carrier: Vec<u8>,
    //
    // NOTE — the fold's DIGEST is deliberately NOT carried. It is the running Poseidon absorb over the block's
    // padded nullifiers, and EVERY verifier derives it itself (treelessly: the padded set comes from the block's own
    // real spends + committed pre-root, no tree). A *carried* digest would have to be TRUSTED, and a trusted digest
    // proves nothing — a producer could weld any set it liked into the transcript. Verifier-derived is what makes a
    // tampered nullifier set diverge Fiat-Shamir and REJECT ([[feedback_always_trustless]]).
}

impl Block {
    /// This block without its proofs: every chain fact stays (header, tags, notes, sets), and the id, which binds them, is
    /// unchanged. An empty `pow_proof` is what every door already reads as "not whole", so a stripped block is never served as one.
    pub fn strip_proofs(&mut self) {
        self.pow_proof = Vec::new();
        self.tag_evidence = Vec::new();
        if let Some(t) = self.note_transition.as_mut() {
            t.agg = Vec::new();
            t.tag_agg = Vec::new();
        }
        if let Some(t) = self.cover_transition.as_mut() {
            t.agg = Vec::new();
        }
        if let Some(t) = self.member_transition.as_mut() {
            t.agg = Vec::new();
        }
        self.nullifier_proof.carrier = Vec::new();
        self.nullifier_proof.fold = Vec::new();
        self.nullifier_proof.sparse_carrier = Vec::new();
        // §22c: the spends' own proofs leave with the block's (no peer is served a proofless block to judge)
        self.tx_bodies = Vec::new();
        self.agg_tables = Vec::new();
    }
}

impl Block {
    /// ⭐ PERFECT-CHAIN B6 — seal this block's payload: every value a node checks against `output_notes` at admission, over the
    /// notes as they stand, in ONE step: the header's `output_notes_root` ([`da_notes_root_of`]), the bundle that proves that root
    /// close to a codeword ([`da_bundle_of`], `da_bundle_admits`), and — under the block's own cover key — the leaves' inputs
    /// ([`da_fronts_of`], B6 piece 1) and the header's `cover_seed_commit` (a block with a payload). A-F319 (lane speed5-tests
    /// 2026-12-11): twelve hand-built fixtures resealed the root alone, so their peers refused them `DaBundleInvalid`, then
    /// `DaFrontsInvalid`, before the door each pin names. The producer and every fixture that replaces the notes call this one
    /// function. A block with no cover key (none is laid without one) keeps the fronts and seed commit it holds.
    pub fn seal_output_notes(&mut self) {
        self.header.output_notes_root = da_notes_root_of(&self.output_notes);
        self.da_bundle = da_bundle_of(&self.output_notes);
        if let Some(key) = self.cover_key.as_ref() {
            self.da_fronts = da_fronts_of(&self.output_notes, key);
            if !self.output_notes.is_empty() {
                self.header.cover_seed_commit = cover_seed_commit_of(crate::cover::header_seed(&self.output_notes, key));
            }
        }
    }

    /// ⭐ DB-223 — this block's transitions commitment over what it carries now ([`transitions_root_of`]).
    #[must_use]
    pub fn transitions_root(&self) -> Hash32 {
        transitions_root_of(
            self.note_transition.as_ref(),
            self.cover_transition.as_ref(),
            self.member_transition.as_ref(),
        )
    }

    /// ⭐⭐ SC8b step 4 — SEAL the header's parts root from its five per-part lists (`part_tuple_leaf` per part j:
    /// the part's subtree io — the header lists the non-empty parts' only, an empty part's is ZERO — its ledger io, DA root, body
    /// commitment and sidecar, a list that does not name part j giving ZERO). A one-part block seals ZERO for both.
    /// ⭐ SC8b 4e stage 3b — SEAL the header's sidecars root over a whole body's part sidecar digests (ZERO at one part), and each
    /// part path's `sidecar_merkle` when the body carries one path a part. Called by the producer when its lanes are laid, before the
    /// lane roots and the fold read it ([`lane_sidecars`]).
    pub fn seal_sidecars_root(&mut self) {
        let k = parts_of(self);
        if k <= 1 || !is_whole(self) {
            if k <= 1 {
                self.header.solstice_sidecars_root = Hash32::ZERO;
            }
            return;
        }
        let digests = part_sidecars_of(self);
        self.header.solstice_sidecars_root = parts_root(&digests);
        self.seal_sidecar_paths(&digests);
    }

    /// The part paths' `sidecar_merkle` over `digests` — only while they reach the header's sidecars root (a body whose lanes moved
    /// after the root was sealed gets none, and every door refuses it: never a path to a root the header does not name).
    fn seal_sidecar_paths(&mut self, digests: &[Hash32]) {
        if self.part_paths.len() != digests.len() || parts_root(digests) != self.header.solstice_sidecars_root {
            return;
        }
        for (j, pp) in self.part_paths.iter_mut().enumerate() {
            pp.sidecar_merkle = parts_root_path(digests, j).unwrap_or_default();
        }
    }

    /// ⭐⭐ SC8b stage 4 — DROP THE k-SIZED LISTS from a header its parts root and sidecars root now commit (the producer's scratch: its
    /// own pipeline writes them, `seal_parts_root` reads them into the tuples, and they leave before the id is ground). Counts leave
    /// only when the padded form derives them. SCALE: the header is then constant in k.
    pub fn drop_part_lists(&mut self) {
        if self.header.solstice_parts_root == Hash32::ZERO || self.header.solstice_sidecars_root == Hash32::ZERO {
            return;
        }
        let h = &mut self.header;
        h.solstice_part_ios = Vec::new();
        h.solstice_part_ledger_ios = Vec::new();
        h.solstice_part_da_roots = Vec::new();
        h.solstice_part_bodies = Vec::new();
        h.solstice_part_sidecars = Vec::new();
        if counts_derivable(h) {
            h.solstice_part_counts = Vec::new();
        }
    }

    pub fn seal_parts_root(&mut self) {
        let k = parts_of(self);
        if k > 1 && !is_whole(self) {
            return; // ⭐ SC8b stage 4: a stripped body never reseals (its header's root names parts it does not hold)
        }
        if k > 1 && is_whole(self) {
            let digests = part_sidecars_of(self);
            self.seal_sidecar_paths(&digests); // ⭐ SC8b 4e stage 3b: paths laid after the lanes reach the sealed sidecars root
        }
        if k <= 1 {
            self.header.solstice_parts_root = Hash32::ZERO;
            self.header.solstice_ledger_tree_io = Hash32::ZERO;
            return;
        }
        let counts = block_part_counts(&self.header);
        let get = |v: &[Hash32], j: usize| v.get(j).copied().unwrap_or(Hash32::ZERO);
        // ⭐ SC8b 4e stage 3b: the sidecars from the whole body itself (its header list may be gone), else the list
        let sidecars = part_sidecars_of(self);
        // ⭐ SC8b stage 4: the DA roots from the body's own lanes when the header no longer lists them
        let da_roots = if self.header.solstice_part_da_roots.is_empty() { part_da_roots_of(self).unwrap_or_default() } else { self.header.solstice_part_da_roots.clone() };
        let mut nonempty = 0usize;
        let leaves: Vec<Hash32> = (0..k)
            .map(|j| {
                let io = if counts.get(j).copied().unwrap_or(0) > 0 {
                    let x = get(&self.header.solstice_part_ios, nonempty);
                    nonempty += 1;
                    x
                } else {
                    Hash32::ZERO
                };
                part_tuple_leaf(&io, &get(&self.header.solstice_part_ledger_ios, j), &get(&da_roots, j), &get(&self.header.solstice_part_bodies, j), &get(&sidecars, j))
            })
            .collect();
        self.header.solstice_parts_root = parts_root(&leaves);
        // ⭐ SC8b step 4c: a whole body's paths (one a part) carry each part's tuple and its Merkle path to the root
        if self.part_paths.len() == k {
            let mut nonempty = 0usize;
            for j in 0..k {
                let io = if counts.get(j).copied().unwrap_or(0) > 0 {
                    let x = get(&self.header.solstice_part_ios, nonempty);
                    nonempty += 1;
                    x
                } else {
                    Hash32::ZERO
                };
                let tuple = [io, get(&self.header.solstice_part_ledger_ios, j), get(&da_roots, j), get(&self.header.solstice_part_bodies, j), get(&sidecars, j)];
                let merkle = parts_root_path(&leaves, j).unwrap_or_default();
                self.part_paths[j].tuple = tuple;
                self.part_paths[j].merkle = merkle;
            }
        }
        // (the ledger-tree io is the node's to seal — it needs the prover crate's ledger-tree fold — beside the part ledger ios where
        // the node lays the roots, `node.rs`'s `solstice_ledger_tree_io` assignment)
    }

    /// ⭐ DB-223 — SEAL the header's transitions commitment over the transitions this block carries. Called by the
    /// producer after the LAST transition is attached and BEFORE the header is ground (the PoW binds it).
    pub fn seal_transitions_root(&mut self) {
        // ⭐ §22c: the note transition commits the spend transactions this block carries beside it, under its cover key
        // (`tx_bodies_commit`), so the root sealed below binds them into the id like every other carried byte.
        // ⭐ SC8 g3: a WIDE whole body commits its parts' body commitments (the header's `solstice_part_bodies`) and the tables
        let bodies = if crate::params::canon_live() && parts_of(self) > 1 && is_whole(self) {
            match part_bodies_commits(self) {
                Some(pb) => {
                    self.header.solstice_part_bodies = pb;
                    // ⭐ SC8b 4e stage 2: the parts root (over every part's tuple, its body commitment among them) is sealed first,
                    // and the transition commits IT — one hash for any k — never the per-part list
                    self.seal_parts_root();
                    carried_commit_parts(self.cover_key.as_ref(), &[self.header.solstice_parts_root], &self.agg_tables)
                }
                None => carried_commit(self.cover_key.as_ref(), &self.tx_bodies, &self.agg_tables),
            }
        } else {
            carried_commit(self.cover_key.as_ref(), &self.tx_bodies, &self.agg_tables)
        };
        if let Some(nt) = self.note_transition.as_mut() {
            nt.bodies = bodies;
        }
        // CONSENSUS-DERIVED-REVIEWED: `self` is the BLOCK, not a node — the value is a pure hash of this block's own
        // carried transition fields (`transitions_root_of`), so every node computes it identically from the block;
        // no node state is read.
        let root = transitions_root_of(
            self.note_transition.as_ref(),
            self.cover_transition.as_ref(),
            self.member_transition.as_ref(),
        );
        self.header.transitions_root = root;
        self.seal_parts_root(); // ⭐ SC8b step 4: after every per-part list is final (the body commitments are laid just above)
        // ⭐⭐ SC8b stage 4: the k-sized lists leave the header now that its roots and the parts' paths commit them (a later seal of
        // this body re-derives what it needs: the lanes, the bodies, and the ios its ledger join lays again)
        if crate::params::canon_live() && parts_of(self) > 1 && is_whole(self) {
            self.drop_part_lists();
        }
    }

    /// The bytes this block holds in RAM (every variable-width field summed from its real length, plus the
    /// fixed struct) — the number a store of blocks reports to `/ram_census`. Summed, never a written-down
    /// "bytes per block" (the §AG lesson): the proof, carrier and payload widths drift with the decider.
    #[must_use]
    pub fn census_bytes(&self) -> usize {
        core::mem::size_of::<Block>()
            + self.header.parents.len() * core::mem::size_of::<BlockId>()
            + self.tx_ids.len() * core::mem::size_of::<Hash32>()
            + self.pow_proof.len()
            + self.agg_tables.iter().map(Vec::len).sum::<usize>()
            + self.note_transition.as_ref().map(|t| t.agg.len() + t.tuples.len()).unwrap_or(0)
            + self.cover_transition.as_ref().map(|t| t.agg.len() + t.tags.len()).unwrap_or(0)
            + self.member_transition.iter().map(|t| t.agg.len() + t.tuples.len()).sum::<usize>()
            + self.nullifier_proof.carrier.len()
            + self.nullifier_proof.padded_tags.len() * 32
            + self.output_notes.len()
            + self.oli_tags.len()
            + self.account_targets.len()
            + self.bond_set.len()
            + self.credit_set.len()
            + self.dir_set.len()
            + self.letter_set.len()
            // ⛔ SOL-RAM-1 (2026-11-27): the Solstice body fields were missing, so a store of Solstice blocks read small in
            // `/ram_census` while the process grew ~1 GB a minute — the census must see what a held block actually holds
            + self.wide_objects.iter().map(Vec::len).sum::<usize>()
            + self.tx_bodies.iter().map(Vec::len).sum::<usize>()
            + self.solstice_object_items.iter().map(|o| (o.tags.len() + o.outputs.len()) * 32).sum::<usize>()
            + self.pair_notes.len()
            + self.solstice_ledgers.iter().map(|t| t.agg.len() + t.tuples.len()).sum::<usize>()
            + self
                .part_paths
                .iter()
                .map(|p| {
                    core::mem::size_of::<PartPath>()
                        + p.steps.len() * core::mem::size_of::<(Option<[u32; 8]>, bool, [u32; 8])>()
                        + p.ledger.len() * core::mem::size_of::<(Option<[u32; 8]>, bool)>()
                        + p.merkle.len() * core::mem::size_of::<Option<Hash32>>()
                })
                .sum::<usize>()
            + self.note_commitments.len()
            + self.tag_evidence.len()
    }

    pub fn id(&self) -> BlockId {
        self.header.id()
    }
}

/// ⭐ A HELD BLOCK WITH ITS ID COMPUTED ONCE, at the moment it is held. A block id is `blake3(header.preimage())` — an
/// allocation plus a hash — and the node's held sets are searched by id in loops every relay tick (`holds_only_a_shell`,
/// `batch_have_ids`, the fold's body lookups: ~40 `.find(|b| b.id() == x)` sites). MEASURED 2026-10-06 (simulator
/// profile, T1.7): `locator_ask → batch_have_ids → holds_only_a_shell → BlockHeader::id` was 15 % of the journey's wall
/// time, re-hashing the same ~90 headers per asked id. Read-only by construction: it derefs to the `Block` (every field
/// and method as before) and has no `DerefMut`, so the header the id was computed from can never change under it; its
/// own `id()` shadows `Block::id` and returns the stored value, which is the same value. cons: 32 bytes per held block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdBlock {
    // The holder and its one in-flight checkpoint can share the immutable
    // proof. A note or table repair detaches the live version first.
    // Neither the allocation nor the cached ID is part of the wire.
    block: std::sync::Arc<Block>,
    id: BlockId,
}

impl IdBlock {
    #[must_use]
    pub fn new(block: Block) -> Self {
        let id = block.id();
        Self { block: std::sync::Arc::new(block), id }
    }
    /// The id, computed when the block was held.
    #[must_use]
    pub fn id(&self) -> BlockId {
        self.id
    }
    #[must_use]
    pub fn block(&self) -> &Block {
        &self.block
    }
    #[must_use]
    pub fn into_block(self) -> Block {
        std::sync::Arc::unwrap_or_clone(self.block)
    }
    /// Set the held body's notes: the one change a held block admits. `output_notes` is `#[serde(skip)]` and no part of
    /// the id (the header commits the notes by root, and the caller has checked that root —
    /// `Node::body_from_record`), so the header the id was computed from is untouched.
    /// O1-INFINITY-REVIEWED: an in-RAM field of a block already held (serde-skipped: never encoded, never on disk);
    /// nothing is written or keyed, and the held set this is called over is bounded by protocol constants.
    pub fn set_output_notes(&mut self, notes: Vec<u8>) {
        std::sync::Arc::make_mut(&mut self.block).output_notes = notes;
    }
    /// Set the held body's aggregate openings tables when the held copy lacks them (ROOT-TABLES, 2026-11-30). Like the notes, the
    /// tables ride the envelope's tail and are no part of the header the id was computed from (the header binds the root's io, and
    /// every reader checks the tables against it), so the id is untouched.
    pub fn set_agg_tables(&mut self, tables: Vec<Vec<u8>>) {
        std::sync::Arc::make_mut(&mut self.block).agg_tables = tables;
    }
}

impl std::borrow::Borrow<Block> for IdBlock {
    fn borrow(&self) -> &Block {
        self.block()
    }
}

impl serde::Serialize for IdBlock {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.block().serialize(serializer)
    }
}

impl std::ops::Deref for IdBlock {
    type Target = Block;
    fn deref(&self) -> &Block {
        &self.block
    }
}

impl From<Block> for IdBlock {
    fn from(block: Block) -> Self {
        Self::new(block)
    }
}

#[cfg(all(test, feature = "pins-core"))]
mod block_bytes_tests;

#[cfg(all(test, feature = "pins-core"))]
mod consensus_identity_is_the_live_chains_tests {
    /// ⭐⭐⭐ THE GENESIS ID THIS BINARY DERIVES **IS** THE LIVE CHAIN'S — the one check that says whether
    /// a deploy CONTINUES the chain or forks it, pinned to a literal so it can never drift silently.
    ///
    /// A block id is `blake3(header.preimage())`, so ANY change to `preimage()` — a field added, removed,
    /// or reordered — moves every id including genesis, and a node built that way cannot follow the chain
    /// its own datadir describes. That is not a theoretical risk: MEASURED 2026-08-26, binding an AMM
    /// `amm_set_root` into the preimage moved testnet genesis off `fc6a3623…`, which meant the live pair's
    /// 154k-block checkpoints belonged to an id-space the new binary did not share; the field was retired
    /// at source and the id came back. This literal is the live chain's own `chain_id` as both running
    /// daemons report it on /get_info at heights 153,765 and 154,824.
    ///
    /// If this test goes RED, the change under it is a HARD FORK. That may be intended — but it then
    /// requires a coordinated reset, and `NodeSnapshot::chain_id` + the restore gate are what keep an
    /// un-reset node from silently resuming a foreign tip. Update this literal ONLY together with that
    /// decision, never to make a red test green.
    ///
    /// ⭐⭐⭐ RE-GENESIS 2026-09-15, DELIBERATE AND USER-AUTHORISED — §BA. `BlockHeader::credit_set_root`
    /// entered the preimage, so every id moved and testnet genesis went
    /// `fc6a3623…` → `593957f8…`. This is the coordinated reset the doc above describes, not a red test
    /// made green: the root binds `Block::credit_set`, the justification sidecar that lets a peer tell an
    /// honest credit from a planted one, and an UNBOUND justification sidecar is worse than none — a relay
    /// could append the object that excuses whatever note it wanted to plant, with the block id unchanged.
    /// The 2026-08-26 precedent above is the OPPOSITE case and stays instructive: `amm_set_root` was
    /// retired at source because it bought nothing. This one closes an unlimited-mint hole measured on a
    /// peer, so the fork is the price and it was paid on purpose.
    ///
    /// ⭐⭐⭐ RE-GENESIS #7, 2026-09-22, DELIBERATE AND USER-AUTHORISED — THE Z-BUILD. `BlockHeader::del_set_root`
    /// LEFT the preimage: the deletion model it committed is retired at source (the tree, the sidecars, the
    /// presence serve and the readiness class with it), because a public deletion set named the spent note's
    /// COMMITMENT and so linked every spend to its receipt — the digital-cash pillar's last graph leak. A
    /// spend is now authorised by its NULLIFIER against the sharded sparse set (Zcash's shape, with the
    /// monotone set partitioned so no node holds it all). Every id moved with the field, testnet genesis
    /// went `593957f8…` → `fc6a3623…`, and the live pair was reset onto it deliberately. As above: this
    /// literal moved as PART of the decision, never to make a red test green.
    ///
    /// ⭐ RE-GENESIS #8 — DB-165 (2026-09-24) added `note_commitments_root` to the preimage, and the live pair was
    /// reset onto it (pre-authorised: every node is a testnet node until launch). The literal did not move with
    /// that change. MEASURED 2026-09-28: this tree derives `593957f8…`, and the live pair's `/get_info` `chain_id`
    /// is `593957f8a4ad…` (height 3,061). That is the SAME id as before re-genesis #7, and it is no revert:
    /// every root in a genesis header is zero, so the genesis id depends only on how many 32-byte roots the
    /// preimage holds. Counted from the backups: 22 before Z (09-18), 21 after Z (09-22), 22 after DB-165 (09-24).
    /// A header change that ADDS a root and one that REMOVES one can therefore cancel in this literal. The
    /// non-genesis ids still moved, and `del_set_root` is still out of the preimage.
    ///
    /// ⭐⭐⭐ RE-GENESIS #9, 2026-09-29, DELIBERATE AND PRE-AUTHORISED (every node is testnet until launch) — DB-223.
    /// `BlockHeader::transitions_root` entered the preimage: it binds the block's carried note, cover and membership
    /// transitions, the only evidence a peer holding no tx body has for a block's spend outputs and inputs. Unbound,
    /// a relay could strip a genuine transition and the copy kept the block's id, so a peer grafting it refused what
    /// every other peer recorded. Genesis carries none and commits the fixed empty-transitions marker, which is NOT a
    /// zero root, so the genesis id moved: `593957f8…` → `efa9f0e6…`. The live pair is reset onto it as part of this
    /// decision, never to make a red test green.
    ///
    /// ⛔ RE-GENESIS #10 WAS REVERSED BEFORE ANY ROLL (2026-09-30). DB-353 band landing 2 (a) bound a carried band
    /// transition into `transitions_root_of` as a fourth part and moved the id to `8153fd62…`; the same day the band moved
    /// to the RELAY (spec §11.10: a verified chunk has one post over the fold-canonical admitted set, so the band is a
    /// function of the chain and needs no block to carry it), the field left the block and the commitment returned to its
    /// v1 three-part form — so the genesis id is `efa9f0e6…` again, the id the live pair never left.
    /// TWO-PARTY-REVIEWED: the genesis id is a pure function of the network prefix that every node computes alone and
    /// identically; the cross-process claim (both live daemons on this id) is the real-node gate's `/get_info` check.
    #[test]
    fn testnet_genesis_id_still_matches_the_live_chain() {
        // RE-PINNED 2026-10-24 (lane a §RF-3): `cover_seed_commit` joined the preimage — a DELIBERATE re-genesis
        // (pre-authorized testnet reset, all HFs at height 1); the live pair is paused until F4 and rolls onto this id.
        // RE-PINNED again 2026-10-24 12:18 (lane a §RF-3): `member_ring_commit` joined the preimage (was 121e2601…).
        // RE-PINNED 2026-11-10 (lane goods, attribution on the bus 13:09 by lane dcash): the source has derived 73bd8768…
        // since the header's state commits landed (0dcbbbcb, 2026-11-06) and the wallet's network descriptor was moved to
        // it then; this literal was left on 87feeb17… and the pin read RED on main. No consensus byte moved here.
        let want = "f10d0361e0ca1972264cc40d602cb41104649b9c8ada7d964057512b9e0f7a13";
        let prefix = crate::params::network_genesis_prefix("testnet");
        let got = super::genesis_header_for_network(&prefix).id();
        let got_hex: String = got.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            got_hex, want,
            "TESTNET GENESIS ID MOVED — this binary derives a chain the live nodes are not on. Something \
             under `BlockHeader::preimage` changed: every block id moved with it, so deploying this \
             binary forks the network away from its own 154k-block datadirs. Either revert the consensus \
             change, or accept the fork DELIBERATELY (coordinated reset) and update this literal as part \
             of that decision."
        );
    }
}

#[cfg(all(test, feature = "pins-core"))]
mod genesis_names_its_network_tests {
    use super::genesis_header_for_network;
    use crate::params::network_genesis_prefix;

    /// ⭐⭐⭐ TWO NETWORKS MUST BE VISIBLY DIFFERENT AT `chain_id`, OR A SPLIT IS INVISIBLE.
    ///
    /// TWO-PARTY-REVIEWED: this is the PRECONDITION two parties agree on, asserted on the shared value both
    /// sides compute independently — the cross-node adopt itself is covered by the DSYNC tests.
    ///
    /// What this would have caught, measured live on one machine: three running nodes ALL reporting
    /// `chain_id 449560a82e7d06df`, while every DSYNC adopt between them returned `GenesisMismatch` forever.
    /// The genesis header was all-constant, so its block id — which `/get_info` publishes as `chain_id` — was a
    /// GLOBAL CONSTANT identical on every network, while the adopt gate compared the per-network id prefix.
    /// A node with no `MONEROUSD_NET` takes the mainnet prefix and a wallet-spawned node passes testnet, so two
    /// nodes on one desktop sat on different chains, meshed over Tor, exchanged bundles, rejected all of them,
    /// and each extended its own chain looking perfectly healthy. Funds cannot move between two devices that
    /// can never adopt each other's chain.
    ///
    /// Ethereum settles this the same way: the genesis config differs per network so the genesis HASH differs,
    /// and peers compare it in the handshake. A shared genesis id across networks is the anomaly, not the fix.
    #[test]
    fn a_genesis_id_names_its_network_so_two_chains_can_never_look_identical() {
        let testnet = genesis_header_for_network(&network_genesis_prefix("testnet")).id();
        let mainnet = genesis_header_for_network(&network_genesis_prefix("mainnet")).id();
        assert_ne!(
            testnet, mainnet,
            "testnet and mainnet published the SAME chain_id. Every fork-detector comparing it sees agreement \
             between nodes that share no chain, while every adopt fails as GenesisMismatch — the exact silent \
             island measured on this machine."
        );

        // …and the same network must be IDENTICAL, computed independently, or two honest devices could never
        // agree. Both halves have to hold: a per-device genesis would also make these ids differ.
        let a = genesis_header_for_network(&network_genesis_prefix("testnet")).id();
        let b = genesis_header_for_network(&network_genesis_prefix("testnet")).id();
        assert_eq!(
            a, b,
            "two independent computations of ONE network's genesis disagreed — nothing device-specific may \
             enter genesis or no two installs could ever converge."
        );
        assert_eq!(a, testnet, "the same network must be stable across calls");
    }
}

/// ⭐⭐⭐ §BA — THE CREDIT SET'S ONE ENCODING, PRODUCER AND VERIFIER SHARING IT.
///
/// `u32 len ‖ bytes` per framed chain object, in the producer's staging order. ONE spelling: the producer
/// writes with [`credit_set_encode`] and every verifier reads with [`credit_set_iter`], so the two can
/// never drift into the two-encodings class that cost the DEX a double payout.
///
/// ⛔ THE LENGTH PREFIX IS BOUNDED BEFORE IT IS TRUSTED. A `u32` read off the wire that is then used to
/// slice is the §AG lane-count class — seven door panics were exactly this shape — so the reader refuses a
/// length that runs past the buffer instead of indexing with it, and refuses more objects than the block
/// has transaction slots.
#[must_use]
pub fn credit_set_encode(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for o in objects.iter().take(crate::cover::BLOCK_FIXED_TX_COUNT) {
        out.extend_from_slice(&(o.len() as u32).to_le_bytes());
        out.extend_from_slice(o);
    }
    out
}

/// Read a credit set back. `None` on ANY malformed byte — a truncated length, a length running past the
/// end, or more objects than the block has transaction slots. Fail-closed: a set that does not parse
/// justifies NOTHING, which refuses the notes attached to it rather than excusing them.
///
/// §POLES: transparently strips constant-shape cover padding (the [`pad_sidecar_to_constant`] sentinel)
/// before parsing, so callers need not know whether the bytes are padded.
///
/// §22b: every wide-object reference is RESOLVED against `wide` (the bytes beside the body) by its carriage hash, so a
/// caller holds the objects themselves, in the producer's order. `None` when the set does not open under `key` OR any
/// reference has no matching bytes — unreadable, never "fewer objects" (the DB-220 class).
#[must_use]
pub fn credit_set_iter(
    bytes: &[u8],
    key: Option<&crate::cover::CoverKey>,
    wide: &[Vec<u8>],
) -> Option<Vec<Vec<u8>>> {
    with_credit_set(bytes, key, wide, |frames| frames.iter().map(|f| f.to_vec()).collect())
}

/// Inspect a complete, opened set in producer order. A missing reference anywhere
/// prevents the callback from seeing even a prefix. Both the frame index and the
/// opening belong to this call. No borrowed bytes survive a reorg, restart or join.
#[must_use]
pub fn with_credit_set<T>(
    bytes: &[u8],
    key: Option<&crate::cover::CoverKey>,
    wide: &[Vec<u8>],
    read: impl FnOnce(&[&[u8]]) -> T,
) -> Option<T> {
    let (plain, start) = checked_credit_buffer(bytes, key)?;
    let mut frames = credit_frame_slices(&plain[start..])?;
    let lookup = wide_lookup(&frames, wide);
    for frame in &mut frames {
        if let Some(h) = wide_ref_hash(frame) {
            *frame = lookup(&h)?.as_slice();
        }
    }
    Some(read(&frames))
}

/// Index only the names in this one block's bounded frame list. Keep the first match,
/// as a linear search would. Callers still judge each frame in its original order.
/// No entry or decision survives a block read, restart, reorg or join.
pub(crate) fn wide_lookup<'a>(
    frames: &[impl AsRef<[u8]>],
    wide: &'a [Vec<u8>],
) -> impl Fn(&[u8; 32]) -> Option<&'a Vec<u8>> {
    let mut named = std::collections::BTreeMap::new();
    if !wide.is_empty() {
        for name in frames.iter().filter_map(|f| wide_ref_hash(f.as_ref())) {
            named.insert(name, None);
        }
    }
    let mut missing = named.len();
    for object in wide {
        if missing == 0 {
            break;
        }
        if let Some(slot) = named.get_mut(&wide_carriage_hash(object)) {
            if slot.is_none() {
                *slot = Some(object);
                missing -= 1;
            }
        }
    }
    move |h| named.get(h).copied().flatten()
}

/// The sealed set's raw FRAMES (inline objects and wide references unresolved) — for a counter or a door that judges
/// shape only. Every reader that APPLIES or JUDGES objects reads [`credit_set_iter`].
#[must_use]
pub fn credit_set_frames(bytes: &[u8], key: Option<&crate::cover::CoverKey>) -> Option<Vec<Vec<u8>>> {
    let (plain, start) = checked_credit_buffer(bytes, key)?;
    credit_set_iter_plain(&plain[start..])
}

/// §22b — the set opens under `key` and names a wide object `wide` does not hold: the body is INCOMPLETE here (a
/// reader waits for the whole body; the door refuses it as a body).
#[must_use]
pub fn credit_set_wide_missing(bytes: &[u8], key: Option<&crate::cover::CoverKey>, wide: &[Vec<u8>]) -> bool {
    credit_set_frames(bytes, key).is_some_and(|frames| {
        let lookup = wide_lookup(&frames, wide);
        frames.iter().filter_map(|f| wide_ref_hash(f)).any(|h| lookup(&h).is_none())
    })
}

/// ⭐ §22b — THE INLINE BOUND. A carriage at most this wide rides the sealed set whole; a wider one rides as a 40-byte
/// [`wide_ref_of`] reference with its bytes beside the body. Set so the sealed set is a list of REFERENCES: MEASURED
/// (`[frame-cost]` at the pool door, 2026-10-28) only a BridgeCredit (115 B) is smaller; every proof- or signature-carrying
/// object is ≥ 5,307 B (a FinalityVote: one ML-DSA-65 key + signature). An 8 KiB bound held two finality votes per block
/// and a validator set could not finalize (`overlays_finality_and_runtime_governance` RED, "2/3 … finalizes: 0"); at 256 B
/// the 16 KiB set holds ~350 references per block — the per-block object count bound — with every object's bytes
/// beside the body, each travelling once per peer exactly as the pre-§22 inline set carried them.
pub const CREDIT_INLINE_MAX: usize = 256;
/// A wide reference's frame body: this marker, then the carriage's hash. Never a chain object (`chain_object::unframe`
/// reads `b"MUSD"` first), so no reader can mistake one for the other.
pub const WIDE_REF_MAGIC: [u8; 8] = *b"WIDEREF1";
/// The reference's whole length.
pub const WIDE_REF_BYTES: usize = 8 + 32;

#[cfg(test)]
std::thread_local! {
    static CREDIT_READ_HASHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CREDIT_OPENINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The hash a wide reference names: its carriage under its own domain.
#[must_use]
pub fn wide_carriage_hash(carriage: &[u8]) -> [u8; 32] {
    #[cfg(test)]
    CREDIT_READ_HASHES.with(|n| n.set(n.get() + 1));
    let mut h = blake3::Hasher::new_derive_key("MUSD/credit-wide/v1");
    h.update(carriage);
    *h.finalize().as_bytes()
}

/// The reference frame for a wide carriage.
#[must_use]
pub fn wide_ref_of(carriage: &[u8]) -> Vec<u8> {
    let mut r = Vec::with_capacity(WIDE_REF_BYTES);
    r.extend_from_slice(&WIDE_REF_MAGIC);
    r.extend_from_slice(&wide_carriage_hash(carriage));
    r
}

/// The hash a frame names when it is a wide reference (exact shape), else `None`.
#[must_use]
pub fn wide_ref_hash(frame: &[u8]) -> Option<[u8; 32]> {
    (frame.len() == WIDE_REF_BYTES && frame[..8] == WIDE_REF_MAGIC).then(|| frame[8..].fixed::<32>())
}

/// The frame bytes one carriage costs the sealed set (its length prefix included): whole when inline, a reference when
/// wide. The ONE cost every selector (`Mempool::select_for_template_reserving`, the producer's reserve) reads.
#[must_use]
pub fn credit_frame_cost(carriage_len: usize) -> usize {
    4 + if carriage_len > CREDIT_INLINE_MAX { WIDE_REF_BYTES } else { carriage_len }
}

/// §22b — the producer's split: each carriage stays inline or becomes a reference whose bytes go beside the body.
/// Order is kept (the frames are the producer's staging order); a carriage named twice is carried once.
#[must_use]
pub fn split_wide_carriages(carriages: &[Vec<u8>]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut frames, mut wide): (Vec<Vec<u8>>, Vec<Vec<u8>>) = (Vec::new(), Vec::new());
    for c in carriages {
        if c.len() > CREDIT_INLINE_MAX {
            frames.push(wide_ref_of(c));
            if !wide.contains(c) {
                wide.push(c.clone());
            }
        } else {
            frames.push(c.clone());
        }
    }
    (frames, wide)
}

/// §22b — seal `carriages` the way the producer does: split by [`CREDIT_INLINE_MAX`], seal the frames under `key`, and hand
/// back the sealed bytes with the wide objects that go beside the body. `None` when the frames exceed the budget.
#[must_use]
pub fn seal_carriages(carriages: &[Vec<u8>], key: &crate::cover::CoverKey) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let (frames, wide) = split_wide_carriages(carriages);
    Some((credit_set_seal(&frames, key)?, wide))
}

/// §22b — keep only the wide bytes the sealed set NAMES (a relay that appended extra bytes beside a body adds nothing:
/// they are dropped, never held). Without the key nothing can be judged, so nothing is kept — the fold heals the body.
pub fn retain_named_wide(block: &mut Block) {
    let named: Vec<[u8; 32]> = credit_seal_key(&block.header, block.cover_key.as_ref())
        .and_then(|k| credit_set_frames(&block.credit_set, Some(&k)))
        .map(|fs| fs.iter().filter_map(|f| wide_ref_hash(f)).collect())
        .unwrap_or_default();
    block.wide_objects.retain(|w| named.contains(&wide_carriage_hash(w)));
    block.wide_objects.dedup();
}

/// ⭐ §22c — THE COMMITMENT TO A BLOCK'S CARRIED SPEND TRANSACTIONS (`NoteTransition::bodies`): keyed BLAKE3 under the
/// block's cover key over the bodies in carried order, each length-prefixed. One definition for the producer
/// (`Block::seal_transitions_root`) and the door (`spend_evidence`). A block with no key commits under the all-zero key
/// (no produced block is key-less: every one carries its reward note and draws a key).
#[must_use]
pub fn tx_bodies_commit(key: Option<&crate::cover::CoverKey>, bodies: &[Vec<u8>]) -> [u8; 32] {
    let k = key.copied().unwrap_or([0u8; 32]);
    let mut h = blake3::Hasher::new_keyed(&k);
    h.update(b"MUSD/block-tx-bodies/v1");
    h.update(&(bodies.len() as u64).to_le_bytes());
    for b in bodies {
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(b);
    }
    *h.finalize().as_bytes()
}

/// ⭐ THE LEVEL AGGREGATE (lane agg) — the commitment `NoteTransition::bodies` holds: [`tx_bodies_commit`] exactly when the
/// block carries no openings table (so every block that aggregates nothing keeps today's bytes and id), and otherwise the
/// same keyed BLAKE3 under its own domain over the bodies AND the tables in carried order. Binding the tables into the id
/// is what makes a relay's flipped table byte a bad COPY (the door re-asks) instead of a block every peer refuses.
#[must_use]
/// ⭐⭐ SOLSTICE SC8 g3 — a WIDE block's body commitment: keyed BLAKE3 over its parts' body commitments (`solstice_part_bodies`)
/// and its tables, under its own domain. The ONE rule the producer's seal, the block door and the compact fill read.
#[must_use]
pub fn carried_commit_parts(key: Option<&crate::cover::CoverKey>, parts: &[Hash32], tables: &[Vec<u8>]) -> [u8; 32] {
    let k = key.copied().unwrap_or([0u8; 32]);
    let mut h = blake3::Hasher::new_keyed(&k);
    h.update(b"MUSD/block-part-bodies-and-agg-tables/v1");
    h.update(&(parts.len() as u64).to_le_bytes());
    for p in parts {
        h.update(p.as_bytes());
    }
    h.update(&(tables.len() as u64).to_le_bytes());
    for t in tables {
        h.update(&(t.len() as u64).to_le_bytes());
        h.update(t);
    }
    *h.finalize().as_bytes()
}

/// ⭐ SC8 g3 — a WHOLE wide body's per-part body commitments (`tx_bodies_commit` over each part's bodies), `None` when its bodies
/// do not number the header's counts.
#[must_use]
pub fn part_bodies_commits(block: &Block) -> Option<Vec<Hash32>> {
    (0..parts_of(block)).map(|j| part_body_range(block, j).map(|r| Hash32(tx_bodies_commit(block.cover_key.as_ref(), &block.tx_bodies[r])))).collect()
}

/// ⭐⭐ SC8 g3 — DOES THIS BODY CARRY THE TRANSACTIONS ITS ID COMMITS? A one-part block: `nt.bodies` over all its bodies (today's rule).
/// A wide block: `nt.bodies` over the header's part commitments and the tables, one commitment a part, and every CARRIED part's
/// bodies equal to its own entry — a holder of some parts and a holder of all reach one verdict.
#[must_use]
pub fn bodies_match_commit(block: &Block, committed: &[u8; 32]) -> bool {
    if !(crate::params::canon_live() && parts_of(block) > 1) {
        return *committed == carried_commit(block.cover_key.as_ref(), &block.tx_bodies, &block.agg_tables);
    }
    // ⭐⭐ SC8b 4e stage 2: a body under a parts root commits THE ROOT, and every carried part's bodies equal its body commitment —
    // the header's entry while the list stands, else its path's tuple proven to the root (never an unproven value)
    if block.header.solstice_parts_root != Hash32::ZERO {
        if *committed != carried_commit_parts(block.cover_key.as_ref(), &[block.header.solstice_parts_root], &block.agg_tables) {
            return false;
        }
        let held = held_part_list(block);
        return held.iter().enumerate().all(|(pos, &j)| {
            let tuple = proven_tuple(&block.header, j, block.part_paths.get(pos));
            let Some(want) = part_value(&block.header.solstice_part_bodies, j, 3, tuple.as_ref()) else { return false };
            part_body_range(block, j).is_some_and(|r| Hash32(tx_bodies_commit(block.cover_key.as_ref(), &block.tx_bodies[r])) == want)
        });
    }
    let pb = &block.header.solstice_part_bodies;
    if pb.len() != parts_of(block) || *committed != carried_commit_parts(block.cover_key.as_ref(), pb, &block.agg_tables) {
        return false;
    }
    held_part_list(block).into_iter().all(|j| {
        part_body_range(block, j).is_some_and(|r| Hash32(tx_bodies_commit(block.cover_key.as_ref(), &block.tx_bodies[r])) == pb[j])
    })
}

pub fn carried_commit(key: Option<&crate::cover::CoverKey>, bodies: &[Vec<u8>], tables: &[Vec<u8>]) -> [u8; 32] {
    if tables.is_empty() {
        return tx_bodies_commit(key, bodies);
    }
    let k = key.copied().unwrap_or([0u8; 32]);
    let mut h = blake3::Hasher::new_keyed(&k);
    h.update(b"MUSD/block-tx-bodies-and-agg-tables/v1");
    for part in [bodies, tables] {
        h.update(&(part.len() as u64).to_le_bytes());
        for b in part {
            h.update(&(b.len() as u64).to_le_bytes());
            h.update(b);
        }
    }
    *h.finalize().as_bytes()
}

/// Decode a transaction carried beside a block using the same content binding on
/// the wire and during local reconstruction. Spend verification still judges it.
#[must_use]
pub fn decode_tx_body(body: &[u8]) -> Option<crate::mempool::PqTx> {
    let tx = crate::chain_object::decode_exact::<crate::mempool::PqTx>(body)?;
    (tx.id == crate::mempool::PqTx::content_id(&tx.blob)).then_some(tx)
}

/// §22c — keep only the transaction bodies the block NAMES, each once, in `tx_ids` order: a body that does not decode,
/// whose id is not its own blob's (`PqTx::content_id`), or whose id the block does not list is dropped, never held (a
/// relay that appended bytes beside a body adds nothing). What a kept body PROVES is the block door's question
/// (`spend_evidence`), not this one's.
pub fn retain_named_tx_bodies(block: &mut Block) {
    let mut by_id: std::collections::HashMap<Hash32, Vec<u8>> = std::collections::HashMap::new();
    for body in std::mem::take(&mut block.tx_bodies) {
        if let Some(tx) = decode_tx_body(&body) {
            by_id.entry(tx.id).or_insert(body);
        }
    }
    block.tx_bodies = block.tx_ids.iter().filter_map(|id| by_id.remove(id)).collect();
}

/// The frame walk over an OPENED (plaintext) credit set — [`credit_set_iter`] after [`credit_set_open`]. Kept
/// separate so the producer can measure what it is about to seal, and so no reader ever walks sealed bytes.
#[must_use]
pub fn credit_set_iter_plain(bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    Some(credit_frame_slices(bytes)?.into_iter().map(<[u8]>::to_vec).collect())
}

fn credit_frame_slices(bytes: &[u8]) -> Option<Vec<&[u8]>> {
    let real_end = sidecar_real_len(bytes);
    let bytes = &bytes[..real_end];
    let mut out: Vec<&[u8]> = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        if off + 4 > bytes.len() {
            return None; // a truncated length prefix
        }
        let n = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) as usize;
        off += 4;
        // BOUND BEFORE SLICING — never `&bytes[off..off + n]` on an unchecked wire length.
        if n == 0 || n > bytes.len() - off {
            return None;
        }
        out.push(&bytes[off..off + n]);
        off += n;
        if out.len() > crate::cover::BLOCK_FIXED_TX_COUNT {
            return None; // more justifications than the block has slots to carry objects in
        }
    }
    Some(out)
}

/// Whether a credit set this reader can OPEN carries any real entries (`false` when it cannot be opened — a
/// caller that must tell "unreadable" from "empty" reads [`credit_set_open`] itself).
/// §POLES: replaces `credit_set.is_empty()` checks now that the field is constant-shape.
#[inline]
pub fn credit_set_has_entries(bytes: &[u8], key: Option<&crate::cover::CoverKey>) -> bool {
    credit_set_real_len(bytes, key).is_some_and(|n| n > 0)
}

/// Whether a block CARRIES a credit set at all (sealed bytes present) — the door-level question, answered with no
/// key. Genesis and a header shell carry none.
#[inline]
#[must_use]
pub fn credit_set_present(bytes: &[u8]) -> bool {
    !bytes.is_empty()
}

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════
// §22 — THE SEALED CREDIT SIDECAR (lane funds, 2026-10-28). `Block::credit_set` was the last register row whose
// bytes an observer could INVERT to the block's real object count: the §POLES pad fixed the LENGTH at 16,384 B, but
// the entries stayed public length-prefixed frames ahead of a `u32::MAX` sentinel, so the keyless `sidecar_real_len`
// walk recovered the count from the bytes alone (MEASURED 1/2/7 → 1/2/7 by
// `a_padded_sidecar_is_measured_for_invertibility_back_to_the_real_count`). A Monero peg-in is not public on Monero,
// so that count was NEW metadata of this chain.
//
// THE CLOSURE borrows the §20.2 record precedent exactly (no new key, no new carriage, no new trust): the whole
// sidecar is SEALED under the block's COVER KEY σ — the key the producer already draws beside the body and that
// already rides to peers on the record lane and never on a wallet route. Sealed = `check(32) ‖ frames ‖ sentinel ‖
// zero pad` to [`SIDECAR_PADDED_BYTES`], XOR-masked by a blake3 XOF keyed by (σ, domain). The header's
// `credit_set_root` binds the SEALED bytes whole, so every door binds the body without the key; the frames are read
// only by a holder of σ (the producer at its own graft; a peer once the record lane delivered the key; the fold, in
// canonical order). A keyless observer — a wallet route, a page, an indexer, the block wire itself — sees 16,384 B
// of uniform cover on every block: MEASURED by the re-stated invertibility pin (observer None · holder Some(k)),
// the same shape §20.2 measured for `Serve::da_record_notes`.
//
// WHY A CHECK PREFIX. A wrong or absent key must read as UNREADABLE, never as "an empty set" (the DB-220 class:
// a peer that silently applied nothing). The 32-byte check is `blake3(σ ‖ domain)`; a mismatch is `None`.
//
// A BLOCK WITH NO NOTES AT ALL (output_notes_root = hash("")): its record is empty, so the record lane serves no σ
// for it — such a block seals under the PUBLIC empty-record key derived from its header (`empty_record_credit_key`),
// so every node can still read it. Every produced block carries its reward note, so in production this key is never
// drawn; it exists so that no shape can stall a fold waiting for a key nobody holds.
//
// cons: +32 B of the 16,384 B budget go to the check (16,348 B of frames per block); a receiver without the record's
// key applies the block's objects at its FOLD (canonical order — the DB-344/DB-274 P4b rule) instead of at graft;
// the frozen consensus corpus is re-recorded (the root now binds the sealed bytes: a hard fork at height 1).
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════

/// ⭐ B6 piece 1 — the envelope's fronts field, right after the cover key: one byte (0 none, 1 present) and, when present, the
/// fixed [`DA_FRONTS_SEGMENT_BYTES`] + 32 bytes of [`da_fronts_of`]. One encoding; any other length is no fronts at all.
fn envelope_put_fronts(bytes: &mut Vec<u8>, fronts: &[u8]) {
    if fronts.len() == DA_FRONTS_SEGMENT_BYTES + 32 {
        bytes.push(1);
        bytes.extend_from_slice(fronts);
    } else {
        bytes.push(0);
    }
}

fn envelope_take_fronts(rest: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    match rest.first()? {
        0 => Some((Vec::new(), &rest[1..])),
        1 if rest.len() > DA_FRONTS_SEGMENT_BYTES + 32 || rest.len() == 1 + DA_FRONTS_SEGMENT_BYTES + 32 => {
            let n = 1 + DA_FRONTS_SEGMENT_BYTES + 32;
            if rest.len() < n {
                return None;
            }
            Some((rest[1..n].to_vec(), &rest[n..]))
        }
        _ => None,
    }
}

/// ⭐ §22 — THE GOSSIP ENVELOPE: a block as one PEER sends it to another — its wire form followed by its 32-byte cover
/// key when the sender holds one. The Block's own encoding (`postcard`, what every wallet route, page and explorer
/// serves) carries NO key (`cover_key` is `#[serde(skip)]`; pinned by `the_wire_carries_no_body_and_no_key`); the key
/// rides only in this node-to-node envelope and on the record lane — the §20.2 audience. A receiver then opens the
/// sealed credit set at GRAFT and applies the block's objects exactly as the producer did (DB-224's "a peer applies
/// from the block alone"), instead of waiting for the record lane's key at its fold.
///
/// §22b: when the body holds wide objects, they follow the key as one `postcard(Vec<Vec<u8>>)` — the BIP152 shape (the
/// block names them by hash, the bytes travel beside it). Wide objects ride only with a key: a reader without the key
/// cannot tell which bytes the block names, so a key-less envelope never carries them.
///
/// §22c: the same tail carries the block's spend transactions ([`Block::tx_bodies`]) and its real notes
/// (`Block::output_notes`), so a receiver judges every stated spend itself at its own door and tells a spend row from a
/// cover row from the body it now holds. The tail is `postcard((wide_objects, tx_bodies, output_notes))`, present when
/// any of the three is; the audience is the one that already receives the cover key (peers), never a wallet route.
#[must_use]
pub fn gossip_encode(block: &Block) -> Vec<u8> {
    gossip_bytes(block, false)
}

/// Full and compact envelopes share the exact same projections. Only the transaction
/// list changes. The producer keeps all its bytes. Serving again after a reorg or a
/// restart derives the envelope solely from this body, without a per-block cache.
fn gossip_bytes(original: &Block, compact: bool) -> Vec<u8> {
    let ledgers_off = ledgers_off_the_wire(original);
    let block = ledgers_off.as_ref().unwrap_or(original);
    let parts_off = parts_off_the_wire(block);
    let block = parts_off.as_ref().unwrap_or(block);
    // Serde skips output_notes on the body. Only the tail can carry them. Derive
    // fronts from the original payload even when the selected part lacks it.
    let Ok(mut bytes) = postcard::to_allocvec(block) else { return Vec::new() };
    let Some(key) = block.cover_key else { return bytes };
    bytes.extend_from_slice(&key);
    envelope_put_fronts(&mut bytes, &fronts_or_derived(original));
    if compact {
        let ids: Vec<_> = block.tx_bodies.iter()
            .filter_map(|b| crate::chain_object::decode_exact::<crate::mempool::PqTx>(b))
            .map(|tx| tx.id.0)
            .collect();
        append_tail(bytes, block, &ids)
    } else {
        append_tail(bytes, block, &frame_slices(&block.tx_bodies))
    }
}

fn frame_slices(frames: &[Vec<u8>]) -> Vec<&serde_bytes::Bytes> {
    frames.iter().map(|v| serde_bytes::Bytes::new(v)).collect()
}

fn append_tail<T: Serialize>(bytes: Vec<u8>, block: &Block, transactions: &[T]) -> Vec<u8> {
    let notes: &[u8] = if crate::params::canon_live() { &[] } else { &block.output_notes };
    if block.wide_objects.is_empty() && transactions.is_empty() && notes.is_empty() && block.agg_tables.is_empty() {
        return bytes;
    }
    let wide = frame_slices(&block.wide_objects);
    let notes = serde_bytes::Bytes::new(notes);
    if block.agg_tables.is_empty() {
        postcard::to_extend(&(wide, transactions, notes), bytes).unwrap_or_default()
    } else {
        let tables = frame_slices(&block.agg_tables);
        postcard::to_extend(&(wide, transactions, notes, tables), bytes).unwrap_or_default()
    }
}

fn into_frames(frames: Vec<serde_bytes::ByteBuf>) -> Vec<Vec<u8>> {
    frames.into_iter().map(serde_bytes::ByteBuf::into_vec).collect()
}

/// The envelope tail, in its ONE encoding for the block's contents: the four-part form (wide objects, transactions,
/// notes, openings tables) exactly when tables are carried, else today's three-part form. Either form with a trailing
/// remainder, an empty tail spelled out, or a four-part form carrying no table is malformed (`None`).
#[allow(clippy::type_complexity)]
fn decode_tail<T: serde::de::DeserializeOwned>(tail: &[u8]) -> Option<(Vec<Vec<u8>>, Vec<T>, Vec<u8>, Vec<Vec<u8>>)> {
    // A postcard tuple has no arity prefix. Read its required fields exactly once,
    // then consume the entire remainder as the one optional, nonempty table list.
    use serde_bytes::ByteBuf;
    let ((wide, txs, notes), after) = postcard::take_from_bytes::<(Vec<ByteBuf>, Vec<T>, ByteBuf)>(tail).ok()?;
    let tables = if after.is_empty() {
        if wide.is_empty() && txs.is_empty() && notes.is_empty() {
            return None;
        }
        Vec::new()
    } else {
        let tables = crate::chain_object::decode_exact::<Vec<ByteBuf>>(after)?;
        if tables.is_empty() {
            return None;
        }
        into_frames(tables)
    };
    Some((into_frames(wide), txs, notes.into_vec(), tables))
}

/// The inverse of [`gossip_encode`]: a block (its `cover_key` set when the envelope carried one, else `None`). A
/// trailing remainder that is not exactly one key is a malformed envelope (`None`) — never a block with a guessed key.
#[must_use]
pub fn gossip_decode(bytes: &[u8]) -> Option<Block> {
    let (mut block, rest): (Block, &[u8]) = postcard::take_from_bytes(bytes).ok()?;
    match rest.len() {
        0 => {}
        n if n < 32 => return None,
        _ => {
            block.cover_key = Some(rest[..32].try_into().ok()?);
            let (fronts, tail) = envelope_take_fronts(&rest[32..])?;
            block.da_fronts = fronts;
            if !tail.is_empty() {
                #[allow(clippy::type_complexity)]
                let (wide, txs, notes, tables) = decode_tail::<serde_bytes::ByteBuf>(tail)?;
                block.wide_objects = wide;
                retain_named_wide(&mut block);
                block.tx_bodies = into_frames(txs);
                retain_named_tx_bodies(&mut block);
                block.agg_tables = tables;
                // §22c: the body, taken only when it IS the body the header commits (a relay's other bytes are dropped)
                if da_notes_root_of(&notes) == block.header.output_notes_root {
                    block.output_notes = notes;
                }
            }
        }
    }
    Some(block)
}

/// ⭐ C1 (SPEED, 2026-11-12) — THE COMPACT ENVELOPE: [`gossip_encode`] with each carried spend transaction replaced by its
/// 32-byte id, for a peer that already pooled it. BORROWED: Bitcoin BIP152 (compact blocks: the block names its
/// transactions, the receiver fills them from its own mempool and asks only for what it lacks).
///
/// MEASURED why (the 24-payer trace, two real nodes, 2026-11-12, docs/SPEED-MAX-PROGRAM §14): a payment is 356,368 B and
/// a block's tail carries every stated spend's body, so a spend-bearing block reached 6.2 MB on a Tor lane of ~200 KB/s,
/// while at more than two nodes every peer had already fetched each body once by the DB-444 inv/getdata relay. A node's
/// pull bandwidth is the chain's throughput ceiling, and this paid it twice per payment.
///
/// What changes and what does not: the hashed block, its proofs, its cover key, its wide objects and its notes are the
/// [`gossip_encode`] bytes exactly; only the tail's transaction list is `Vec<[u8; 32]>` (each body's own id, in the
/// carried order) instead of the bodies. The receiver rebuilds the list from its own pool ([`gossip_decode_compact`]),
/// and [`tx_bodies_commit`] — keyed BLAKE3 over the exact bytes, which the block id commits — decides whether what it
/// rebuilt IS what the block carried. No consensus byte, proof or state changes.
/// cons: the serve decodes each carried body once per answer to read its id (≤ the block's stated spends, ~1 ms each).
#[must_use]
pub fn gossip_encode_compact(block: &Block) -> Vec<u8> {
    gossip_bytes(block, true)
}

/// What a compact envelope rebuilt into.
#[derive(Debug)]
pub enum CompactFill {
    /// Every named transaction came from the pool and the rebuilt list is the one the block commits: the block is whole,
    /// as [`gossip_decode`] of the full envelope would have returned it.
    Whole(Block),
    /// The pool lacks a named transaction, or holds one whose bytes are not the carried ones (the commit differs): the
    /// block cannot be judged from this copy. The caller asks the full envelope; nothing here is a verdict on the block.
    Miss,
}

/// The inverse of [`gossip_encode_compact`], filling each named transaction from `pooled` (the receiver's own pool, the
/// bytes [`gossip_encode`] would carry: `postcard` of the pooled transaction). `None` = a malformed envelope, under the same
/// one-encoding rules as [`gossip_decode`].
///
/// ⛔ The fill is accepted ONLY when [`tx_bodies_commit`] over the rebuilt list equals the transition's `bodies`, the
/// commitment the block id binds — so a pooled copy that differs in any byte from the producer's, a missing one, or a list
/// in another order is a `Miss`, never a block judged on bodies it did not carry. The block door then runs every check it
/// runs on a full copy (`spend_evidence::block_spends_are_evidenced`), on these same bytes.
/// DIGITAL-CASH-PRIVACY-REVIEWED: the fill is local (the receiver's own pool, by the ids the block names); nothing is asked.
#[must_use]
pub fn gossip_decode_compact(bytes: &[u8], pooled: impl Fn(&Hash32) -> Option<Vec<u8>>) -> Option<CompactFill> {
    let (mut block, rest): (Block, &[u8]) = postcard::take_from_bytes(bytes).ok()?;
    match rest.len() {
        0 => {}
        n if n < 32 => return None,
        _ => {
            block.cover_key = Some(rest[..32].try_into().ok()?);
            let (fronts, tail) = envelope_take_fronts(&rest[32..])?;
            block.da_fronts = fronts;
            if !tail.is_empty() {
                #[allow(clippy::type_complexity)]
                let (wide, ids, notes, tables) = decode_tail::<[u8; 32]>(tail)?;
                block.agg_tables = tables;
                block.wide_objects = wide;
                retain_named_wide(&mut block);
                let mut bodies = Vec::with_capacity(ids.len());
                for id in &ids {
                    match pooled(&Hash32(*id)) {
                        Some(b) => bodies.push(b),
                        None => return Some(CompactFill::Miss),
                    }
                }
                block.tx_bodies = bodies;
                retain_named_tx_bodies(&mut block);
                if da_notes_root_of(&notes) == block.header.output_notes_root {
                    block.output_notes = notes;
                }
            }
        }
    }
    // ⭐ SC8 g3: the one rule (a wide block's by its parts' commitments)
    let committed = block.note_transition.as_ref().map(|nt| nt.bodies);
    match committed {
        Some(c) if !bodies_match_commit(&block, &c) => Some(CompactFill::Miss),
        _ => Some(CompactFill::Whole(block)),
    }
}

/// The sealed credit sidecar's one width, on every non-genesis block: the §POLES 16,384 B. §22b keeps it there by
/// construction — only carriages ≤ [`CREDIT_INLINE_MAX`] ride inline, every wider one is a 40-byte reference — so the
/// set holds the reward (`satoshi::REWARD_FRAME_RESERVE`) plus at least one inline object of every small class, and
/// the references of up to ~300 wide objects. MEASURED and REFUTED on the way here (2026-10-28): a constant width at the
/// widest object needs 2 MiB (a five-leg Liquidation is 1,499,500 B), ≈ 37 s per block on a ~56 KB/s Tor lane; 640 KiB
/// refused that liquidation at the pool door. A frame that does not fit this block waits one block (the selection keeps
/// the budget), never refused.
/// cons: none against §POLES — the same 16 KiB on every block; a wide object costs its own bytes once per peer beside
/// the block (exactly what the pre-§22 inline set cost, without the length leak), and a 40-byte reference inside it.
pub const CREDIT_SET_SEALED_BYTES: usize = 16_384;
/// The check prefix's width inside the plaintext.
pub const CREDIT_SET_CHECK_BYTES: usize = 32;
/// The most frame bytes (length prefixes included) one block's credit set can carry: the producer selects objects
/// up to this budget and leaves the rest pooled for the next block (never refused — delayed one block at most).
pub const CREDIT_SET_FRAME_BUDGET: usize = CREDIT_SET_SEALED_BYTES - CREDIT_SET_CHECK_BYTES - 4;
const CREDIT_SEAL_DOMAIN: &[u8] = b"MUSD-credit-seal-v1";

fn credit_seal_check(key: &crate::cover::CoverKey) -> [u8; CREDIT_SET_CHECK_BYTES] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(CREDIT_SEAL_DOMAIN);
    h.update(b"check");
    *h.finalize().as_bytes()
}

// Use the full XOF output as the result. Opening needs no second copy of the sealed input.
// Both directions still visit every byte, including the complete padding.
fn credit_seal_mask(bytes: &[u8], key: &crate::cover::CoverKey) -> Vec<u8> {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(CREDIT_SEAL_DOMAIN);
    h.update(b"mask");
    let mut stream = vec![0u8; bytes.len()];
    h.finalize_xof().fill(&mut stream);
    for (m, b) in stream.iter_mut().zip(bytes) {
        *m ^= *b;
    }
    stream
}

/// The public key a block WITHOUT notes seals its credit set under — a pure function of its header, so every node
/// derives it (see the module note above).
#[must_use]
pub fn empty_record_credit_key(header: &BlockHeader) -> crate::cover::CoverKey {
    let mut h = blake3::Hasher::new_derive_key("MUSD/credit-seal/empty-record-key/v1");
    h.update(header.output_notes_root.as_bytes());
    h.update(header.note_commitments_root.as_bytes());
    h.update(&header.timestamp.to_le_bytes());
    for p in &header.parents {
        h.update(p.as_bytes());
    }
    *h.finalize().as_bytes()
}

/// The key a block's credit set is sealed under, given its header and the cover key its body rides with (`None` when
/// this node holds none yet). A note-less block's key is public; every other block's is its σ.
#[must_use]
pub fn credit_seal_key(header: &BlockHeader, cover_key: Option<&crate::cover::CoverKey>) -> Option<crate::cover::CoverKey> {
    match cover_key {
        Some(k) => Some(credit_seal_key_held(header, k)),
        None => (header.output_notes_root == Hash32::hash(&[])).then(|| empty_record_credit_key(header)),
    }
}

/// [`credit_seal_key`] for a holder of the block's cover key (the producer, which drew it beside the body): always a key —
/// the public empty-record key for a note-less block, else that very cover key. ONE rule; `credit_seal_key` answers through it.
#[must_use]
pub fn credit_seal_key_held(header: &BlockHeader, cover_key: &crate::cover::CoverKey) -> crate::cover::CoverKey {
    if header.output_notes_root == Hash32::hash(&[]) {
        empty_record_credit_key(header)
    } else {
        *cover_key
    }
}

/// SEAL a credit set: the frames of `objects` (the producer's carriages, in order) under `key`, exactly
/// [`CREDIT_SET_SEALED_BYTES`] wide. `None` when the frames exceed [`CREDIT_SET_FRAME_BUDGET`] — the producer bounds
/// its selection before sealing, so this is a refutation of a producer bug, never of a block on the wire.
#[must_use]
pub fn credit_set_seal(objects: &[Vec<u8>], key: &crate::cover::CoverKey) -> Option<Vec<u8>> {
    let frames = credit_set_encode(objects);
    if frames.len() > CREDIT_SET_FRAME_BUDGET {
        return None;
    }
    let mut plain = Vec::with_capacity(CREDIT_SET_SEALED_BYTES);
    plain.extend_from_slice(&credit_seal_check(key));
    plain.extend_from_slice(&frames);
    plain.extend_from_slice(&u32::MAX.to_le_bytes());
    plain.resize(CREDIT_SET_SEALED_BYTES, 0);
    Some(credit_seal_mask(&plain, key))
}

/// OPEN a sealed credit set: the plaintext FRAMES (sentinel and pad still attached, as [`sidecar_real_len`] expects)
/// when `key` is the key it was sealed under. `Some(empty)` for a block that carries no set (genesis, a shell);
/// `None` for a set this reader cannot open — no key, the wrong key, or a malformed width. A caller treats `None` as
/// UNREADABLE (wait for the record lane, or refuse the item), never as empty.
#[must_use]
pub fn credit_set_open(bytes: &[u8], key: Option<&crate::cover::CoverKey>) -> Option<Vec<u8>> {
    let (mut plain, start) = checked_credit_buffer(bytes, key)?;
    plain.drain(..start);
    Some(plain)
}

// Keep the checked prefix in place for readers that only need a slice.
// Empty blocks have no prefix. Every other accepted buffer has full width.
fn checked_credit_buffer(bytes: &[u8], key: Option<&crate::cover::CoverKey>) -> Option<(Vec<u8>, usize)> {
    if bytes.is_empty() {
        return Some((Vec::new(), 0));
    }
    if bytes.len() != CREDIT_SET_SEALED_BYTES {
        return None;
    }
    let key = key?;
    #[cfg(test)]
    CREDIT_OPENINGS.with(|n| n.set(n.get() + 1));
    let plain = credit_seal_mask(bytes, key);
    if plain[..CREDIT_SET_CHECK_BYTES] != credit_seal_check(key) {
        return None;
    }
    Some((plain, CREDIT_SET_CHECK_BYTES))
}

/// The sealed set's real frame length as a KEY HOLDER reads it (`None` when it cannot be opened).
#[must_use]
pub fn credit_set_real_len(bytes: &[u8], key: Option<&crate::cover::CoverKey>) -> Option<usize> {
    checked_credit_buffer(bytes, key).map(|(plain, start)| sidecar_real_len(&plain[start..]))
}

/// The header root of a credit set: the SEALED bytes whole (`da_sidecar_root_of(&[])` for none). One function, so
/// the producer, every door and the fold's shell check cannot drift.
#[must_use]
pub fn credit_set_root_of(sealed: &[u8]) -> Hash32 {
    da_sidecar_root_of(sealed)
}
