//! ⭐⭐ SOLSTICE SC9-PADS (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC9 PADS, NOT COVERS" and the READ / DECIDED lines after
//! it) — A PAD: what fills a part's vacant slot so a block body states its SLOTS, never its payments. Made by the producer at
//! hashing cost (no spend proof, no wrapper, no leaf proof), shaped field by field as a real tree-form body
//! (`spend_evidence::tree_form_of`), and checked inside the part's top node (the tie, row SC9-PADS-TIE) by the relations here:
//! - (⭐⭐ PAD-NATIVE 2026-11-26: its tags, outputs and fee commitment are derived on the SSA row's own permutation,
//!   `usdm_agg::pad_tie::{pad_tags_of, pad_output_cm, pad_fee_cm_of}`, the forms the tie checks; below, the shapes they keep)
//! - its 2 TAGS (⭐⭐ PRIV-1, a canon payment's two) are the first rows of the K = 0 list in the decoy shape: every row a compression of `(bound, m_slot)`,
//!   the cover arm's decoy form, so no pad tag can equal a note's nullifier `Poseidon(sk, leaf)` (a collision across the two
//!   input forms, or the note owner's sk: audit "REFUTED (a suspected hole)") — a producer cannot spend or freeze another
//!   person's note by padding; every row's lane 0 a key word of the pad's own shard, whole (the real forms: a payment's spend tag
//!   and claim tag both state the spent note's whole key word; ⛔⛔ A-F193, `pad_tie::pad_tags_of`);
//! - its 2 OUTPUTS are zero-value note commitments `asset_note_cm(0, USDM_ASSET_TAG, sk)` under fresh keys, packed as a real
//!   commitment (`leaf_to_cm_bytes`, every lane < p: DB-353's one-byte tell closed by construction), each in a note body of a
//!   real note's layout with a REAL ML-KEM-768 ciphertext to a throwaway key (`cover::cover_note`'s shape);
//! - its FEE COMMITMENT opens to 0 under a fresh blind (gate J: a pad pays nothing, and the pools' count never reads it).
//! AI RESISTANT (a) once the tie proves these in circuit; until then a pad is native data the producer makes and no node reads as
//! value (the fold's fee count is 0 under the switch, 2b558be9). SCALE: constant per slot (10 Poseidon images, 2 KEM
//! encapsulations), never a term in nodes, width or height.

use crate::spend_frontier::Digest4;

/// The number of tags a pad carries: a canon payment's (⭐⭐ PRIV-1: its spend tag and claim tag, `cover::CANON_TX_TAGS`), the tie's
/// own count (`usdm_agg::pad_tie::PAD_TAGS`). Pads exist only under the constant chain, so no member-form width applies.
pub const PAD_TAGS: usize = usdm_agg::pad_tie::PAD_TAGS;
const _: () = assert!(PAD_TAGS == crate::cover::CANON_TX_TAGS, "a pad's width is a canon payment's");
const _: () = assert!(usdm_agg::tree_ssa::CANON_PAYMENT_TAGS == crate::cover::CANON_TX_TAGS, "⛔ the node and the aggregator disagree on a canon payment's tags");
/// ⭐⭐ SC9-PADS-CLOCK — the real sends' shapes a node keeps for its pads to draw from (`Node::pad_shape_ring`). ⛔ PAD-CLOCK-GRID
/// (2026-11-27): a pad's clock is the drawn send's clock on the spend grid, never jittered: real sends share the grid value of their
/// hour (`note_transition::wallet_spend_clock`), and a jittered clock was refused by the tree-form door and told a pad apart.
pub const PAD_SHAPE_RING: usize = 512;

/// ⛔⛔ PRIV-L3 PAD-STATEMENT (lane o1, 2026-12-01) — the stripped wrapper statements `(end, now, r, epoch, window_of)` of the real sends
/// laid here, newest last, for each pad to state one (`Node::pad_statement_ring`). A short ring: a statement is valid only while its
/// epoch is open and its window anchor's window builds, so old ones are only redrawn and refused.
pub const PAD_STATEMENT_RING: usize = 64;

/// ⛔⛔ PRIV-L2 STAMP-ONE-LENGTH (lane o1, 2026-12-01) — where every tree-form body's and pad's stamp search starts: 2^14, the first
/// value whose postcard varint is 3 bytes, so a stamp found within 2^21 − 2^14 ≈ 2.1 M tries (the pool's stamp bits are far below 21)
/// is always 3 bytes. MEASURED why (Solstice run 14, `uniform-shape` FAIL): send bodies differed by 2 bytes beside their absence field
/// (a search from 0 lands a 1-, 2- or 3-byte stamp by chance). Any stamp meeting the work is admitted as before (`stamp_work`), so
/// nothing a node checks changes. SCALE: the same expected 2^bits tries.
pub const STAMP_BASE: u64 = 1 << 14;


/// A pad's secrets, all derived from one fresh seed the producer draws per slot and never publishes: the cover bound its tags are
/// the decoys of, the two output keys, the fee blind and the leaf commitment it states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PadSecrets {
    pub bound: Digest4,
    pub sk: [Digest4; 2],
    pub fee_blind: Digest4,
    /// leg A's cross-bind the pad's first wrapper statement states (random, as a real leg A's is under its blind)
    pub lc: Digest4,
    /// ⭐⭐ SAT-PRIV step 4 — leg B's cross-bind its second wrapper statement states; the pad's published leaf commitment is
    /// `P(lc, lc_b)` (`whir_rec_block::payment_leaf_commit`), as every payment's is
    pub lc_b: Digest4,
}

impl PadSecrets {
    /// ⭐⭐ SAT-PRIV step 4 — the leaf commitment the pad publishes: its two legs' fold, a real payment's form.
    #[must_use]
    pub fn published_lc(&self) -> Digest4 {
        usdm_decider::whir_rec_block::payment_leaf_commit(&self.lc, &self.lc_b)
    }
}

/// One field-form digest of `seed` under `domain` (blake3, then the canonical 32-byte → digest map every hashed-in value takes).
fn field_of(seed: &[u8; 32], domain: &str) -> Digest4 {
    let mut h = blake3::Hasher::new_derive_key(domain);
    h.update(seed);
    usdm_decider::poseidon2_compress::hash32_to_digest(h.finalize().as_bytes())
}

impl PadSecrets {
    /// The secrets of the pad seeded by `seed` (32 fresh random bytes the producer draws for one slot).
    #[must_use]
    pub fn of_seed(seed: &[u8; 32]) -> Self {
        Self {
            bound: field_of(seed, "MUSD/sc9-pad/bound/v1"),
            sk: [field_of(seed, "MUSD/sc9-pad/sk0/v1"), field_of(seed, "MUSD/sc9-pad/sk1/v1")],
            fee_blind: field_of(seed, "MUSD/sc9-pad/fee-blind/v1"),
            lc: field_of(seed, "MUSD/sc9-pad/lc/v1"),
            lc_b: field_of(seed, "MUSD/satpriv-pad/lc-b/v1"),
        }
    }

    /// A fresh pad's secrets (the OS RNG); `None` when the OS gives no randomness (the slot is then not padded by this producer,
    /// never padded from a guessable seed).
    #[must_use]
    pub fn fresh() -> Option<Self> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).ok()?;
        Some(Self::of_seed(&seed))
    }
}

/// The pad's tags under key word `word` (24 bits, inside the pad's shard): the K = 0 list, EVERY row's lane 0 the whole word — a real
/// payment's spend tag and claim tag both state the spent note's whole key word (⛔⛔ A-F193: row 1 once cleared the refining bits,
/// the claim tag's form before U1g', and every pad's tag 1 began with byte 0). `None` for a word past
/// [`usdm_decider::whir_rec_block::KEY_WORD_BITS`].
#[must_use]
pub fn pad_tags(s: &PadSecrets, word: u64) -> Option<Vec<Digest4>> {
    use usdm_decider::whir_rec_block::KEY_WORD_BITS;
    if word >= 1 << KEY_WORD_BITS {
        return None;
    }
    // ⭐⭐ PAD-NATIVE (2026-11-26): on the SSA row's own permutation, the one spelling the tie checks (`pad_tie::pad_tags_of`)
    Some(usdm_agg::pad_tie::pad_tags_of(&s.bound, word, PAD_TAGS))
}

/// The pad's two zero-value output commitments.
#[must_use]
pub fn pad_output_cms(s: &PadSecrets) -> [Digest4; 2] {
    s.sk.map(|sk| usdm_agg::pad_tie::pad_output_cm(&sk)) // ⭐⭐ PAD-NATIVE: the tie's one spelling
}

/// The pad's fee commitment: fee 0 under its fresh blind (gate J's form).
#[must_use]
pub fn pad_fee_cm(s: &PadSecrets) -> Digest4 {
    usdm_agg::pad_tie::pad_fee_cm_of(&s.fee_blind) // ⭐⭐ PAD-NATIVE: the tie's one spelling
}

/// One pad output NOTE BODY: a real note's layout (`cover::cover_note`'s) with the zero-value commitment `cm` in front — a real
/// ML-KEM-768 ciphertext to a throwaway key and random-looking amount and view-tag fields. `None` if the KEM primitive fails.
#[must_use]
pub fn pad_note(cm: &Digest4) -> Option<[u8; crate::cover::PQ_NOTE_BYTES]> {
    let mut out = crate::cover::cover_note()?;
    out[..crate::cover::CT_OFF].copy_from_slice(&crate::spend_frontier::leaf_to_cm_bytes(*cm));
    Some(out)
}

/// One pad output as a PAIR note (`faucet::PAIR_NOTE_BYTES`): the zero-value commitment `cm` in front, every later byte drawn
/// from the OS generator — a real pair note's tail (`faucet::seal_pair_note`: the amount and asset under a keyed stream, a view tag,
/// a sealed memo and its MAC) is pseudorandom to everyone but its pair, so the two are one shape. `None` if the generator fails.
#[must_use]
pub fn pad_pair_note(cm: &Digest4) -> Option<[u8; crate::faucet::PAIR_NOTE_BYTES]> {
    let mut out = [0u8; crate::faucet::PAIR_NOTE_BYTES];
    getrandom::getrandom(&mut out).ok()?;
    out[..32].copy_from_slice(&crate::spend_frontier::leaf_to_cm_bytes(*cm));
    Some(out)
}

/// What a pad states that is the CHAIN's or the block's, never its own secret — each the value a real spender at this block states:
/// `word` a key word inside the pad's part's shard; `end`, `now`, `r`, `epoch` the wrapper's (the last closed epoch end, a held
/// record end at or after it, the node's own window root over the records between, the open epoch: `Node::canon_absence_refusal`
/// admits only the chain's); `clock_ms` the send time it states; `weight` the full send's blob length a tree-form body keeps
/// (`spend_evidence::tree_form_of` changes the blob, never the weight); `stamp_bits` the pool's stamp work.
/// NOT CONFIRMED (audit 'SC9 PADS', the PAD TABLE): the clock's distribution — the producer must draw it so no timing test tells a
/// pad from a payment; and that every field left empty here is empty in every real tree-form body (the shape pin decides).
#[derive(Clone, Debug)]
pub struct PadContext {
    pub word: u64,
    pub end: Digest4,
    pub now: Digest4,
    pub r: Digest4,
    pub epoch: u64,
    pub clock_ms: u64,
    pub weight: u32,
    pub stamp_bits: u32,
    /// how many of its two outputs ride the pair lane (0, 1 or 2), drawn from a real send's shape (SC9-PAIR-LANE-COUNT)
    pub pair_units: u8,
    /// ⛔⛔ PRIV-L3 PAD-STATEMENT: the window anchor X0 the pad's wrapper states (a real send's, or the anchor a wallet is served now);
    /// all-zero only where no window is served. MEASURED why (read 2026-12-01): every pad stated `window_of = 0` while every real
    /// payment states its X0 (CERT-SETTLE-CARRY T3), so counting non-zero anchors counted a block's real payments.
    pub window_of: [u8; 32],
}

/// ⭐⭐ SC9-PADS — ONE PAD BODY: a tree-form `PqTx` made field by field to a real tree-form body's shapes (`tree_form_of`): two
/// zero-value output notes, their two clue records (a change's and a recipient's, `omr::Clue::BYTES` of fresh randomness each,
/// ascending by commitment: `oli::canonical_clue_records`' one encoding), the K = 0 tag list, its leaf commitment, its fee
/// commitment of 0, ONE stripped wrapper naming the chain's `(end, now, r, epoch)`, the 36-byte tree blob and its stamp ground to
/// `stamp_bits` (the pad's one CPU term beyond hashing). `None` when the context's word is out of range or the KEM fails.
#[must_use]
pub fn pad_tx(s: &PadSecrets, ctx: &PadContext) -> Option<crate::mempool::PqTx> {
    let tags = pad_tags(s, ctx.word)?;
    let cms = pad_output_cms(s);
    // ⭐⭐ SC9-PAIR-LANE-COUNT (2026-11-25) — a pad's outputs are delivered as a real payment's are under the switch: output 0 a whole
    // note in the payload, output 1 (the change) a PAIR note in the lane (`wallet lib.rs` `pair_change`: "output 1 stays the change").
    // MEASURED why: a pad carried no pair note, so the lane's fronts that are ledger outs counted the block's real payments to every
    // node (the lane's count field is gone too, `cover::pair_lane_reals`).
    // `ctx.pair_units` of its two outputs (the last ones: never a pair output before a whole one, `PqTx::output_units`) are pair
    // notes, the count a real send laid here carried (`Node::pad_shape_ring`)
    let pairs = usize::from(ctx.pair_units.min(2));
    let mut output_notes = Vec::with_capacity(2 * crate::cover::PQ_NOTE_BYTES);
    let mut pair_notes = Vec::with_capacity(pairs * crate::faucet::PAIR_NOTE_BYTES);
    for (i, cm) in cms.iter().enumerate() {
        if i >= 2 - pairs {
            pair_notes.extend_from_slice(&pad_pair_note(cm)?);
        } else {
            output_notes.extend_from_slice(&pad_note(cm)?);
        }
    }
    let mut fronts: Vec<[u8; 32]> = cms.iter().map(|c| crate::spend_frontier::leaf_to_cm_bytes(*c)).collect();
    fronts.sort_unstable();
    let mut note_clues = Vec::new();
    for f in &fronts {
        let mut clue = vec![0u8; crate::omr::Clue::BYTES];
        getrandom::getrandom(&mut clue).ok()?;
        note_clues.extend_from_slice(f);
        note_clues.extend_from_slice(&u16::try_from(clue.len()).ok()?.to_le_bytes());
        note_clues.extend_from_slice(&clue);
    }
    // ⭐⭐ SAT-PRIV step 4: TWO stripped wrapper statements, legs A and B, as every payment carries (one end, one root, one epoch;
    // their lcs fold to the pad's published one)
    let wrapper = |lc: Digest4| crate::nf_sparse::CanonAbsence { proof: Vec::new(), end: ctx.end, now: ctx.now, r: ctx.r, epoch: ctx.epoch, window_of: ctx.window_of, lc };
    // ⛔ PRIV-L2: the one stripped length a real tree form carries (`spend_evidence::stripped_absence_bytes`)
    let absence = crate::nf_sparse::NfAbsenceWitness { proof: crate::spend_evidence::stripped_absence_bytes(&[wrapper(s.lc), wrapper(s.lc_b)])?, ..Default::default() };
    let mut tx = crate::mempool::PqTx {
        fee_cm: crate::spend_frontier::leaf_to_cm_bytes(pad_fee_cm(s)),
        clock_ms: ctx.clock_ms,
        id: crate::hash::Hash32([0u8; 32]),
        weight: ctx.weight,
        blob: Vec::new(),
        nullifiers: tags.iter().map(|t| crate::hash::Hash32(crate::spend_frontier::leaf_to_cm_bytes(*t))).collect(),
        pow_stamp: STAMP_BASE,
        note_clues,
        account_targets: Vec::new(),
        output_notes,
        stake_notes: Vec::new(),
        bond_notes: Vec::new(),
        nullifier_witnesses: Vec::new(),
        nullifier_absence: vec![absence],
        membership_carrier: Vec::new(),
        membership_leaf_commit: crate::spend_frontier::leaf_to_cm_bytes(s.published_lc()),
        membership_tip: Vec::new(),
        membership_folded_through: 0,
        spend_or_decoy: Vec::new(),
        member_carrier: Vec::new(),
        member_tuple: Vec::new(),
        pair_notes,
    };
    tx.blob = crate::agg_root::TREE_TAG.to_vec();
    tx.blob.extend_from_slice(&crate::spend_evidence::tree_statement_commit(&tx));
    tx.id = crate::mempool::PqTx::content_id(&tx.blob);
    tx.pow_stamp = tx.first_stamp_from(STAMP_BASE, ctx.stamp_bits)?;
    Some(tx)
}

/// ⭐⭐ SC9-PADS — a body's tie data in the fold's form (`span_fold_ssa::TiedPart`); `None` unless well formed.
#[must_use]
pub fn tied_of(t: &crate::block::PartTieBody) -> Option<usdm_agg::span_fold_ssa::TiedPart> {
    if !t.well_formed() || t.leaves.len() != usdm_agg::span_fold_ssa::tied_leaf_count() {
        return None;
    }
    let l = |a: &[u32; 8]| -> [usdm_decider::hiding_decider::Fa4; 8] { a.map(<usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::from_u32) };
    Some(usdm_agg::span_fold_ssa::TiedPart { leaves: t.leaves.iter().map(l).collect() })
}

/// Does `tags` hold as pad `s`'s list under some key word (the tie's tag relation, natively)? Every row shares one lane-0 word
/// (A-F193), and every row's lanes 1.. are the decoy `cover_tag_native(bound, row)`'s.
#[must_use]
pub fn pad_tags_hold(s: &PadSecrets, tags: &[Digest4]) -> bool {
    tags.len() == PAD_TAGS && pad_tags(s, tags[0][0]).is_some_and(|want| want == tags)
}

/// ⭐ A-F311 — THE ONE CLOCK OF A PAD drawn from a real send's shape: the send's offset below the chain clock (`off`), applied at
/// this template's chain time, ON THE SPEND GRID (PAD-CLOCK-GRID), and never later than the clock every wallet states at that
/// chain time (`note_transition::wallet_spend_clock`). That bound keeps every pad at or before the block's ledger clock
/// (`ledger_clock_at` is a smaller margin back), so the lay states it. MEASURED why (netsim ui-live-coin-swaps Earn, d8cc1e635 and
/// c237dab1c): a send made in the chain's first 20 minutes states clock 0 (the wallet clock saturates), so its recorded offset is
/// under the margin; drawn at chain time 65–70 min a pad was dated hour 1 against a ledger at hour 0, and 1,604 lays failed with
/// all 31 pads ("[ledger-clock] … hour 1, past the block's ledger hour 0") until the run's end. PRIVACY: an offset at or above
/// the margin (every send after the chain's first 20 minutes) is unchanged; a clamped pad states the clock a wallet states then.
#[must_use]
pub const fn pad_clock(chain_ms: u64, off: u64) -> u64 {
    let drawn = crate::note_transition::spend_clock_floor(chain_ms.saturating_sub(off));
    let wallet = crate::note_transition::wallet_spend_clock(chain_ms);
    if drawn < wallet { drawn } else { wallet }
}

#[cfg(test)]
mod tests {
    /// ⛔ A-F311: a pad drawn from ANY recorded offset is dated at or before the block's ledger clock at every chain time, and a
    /// pad drawn from an offset at or above the wallet margin keeps its drawn clock (the shape the pads hide among is unchanged).
    /// TWO-PARTY-REVIEWED: the second party is every verifier's ledger-clock rule (`ledger_clock_at`, the fold's clock law), which
    /// each case is asserted against; the producer-and-peer proof is the netsim quick proof ui-live-coin-swaps (two nodes).
    #[test]
    fn af311_a_pad_drawn_from_any_offset_is_never_past_the_ledger_clock() {
        use crate::note_transition::{ledger_clock_at, spend_clock_floor, SPEND_CLOCK_GRID_MS, WALLET_CLOCK_MARGIN_MS};
        let minute = 60_000u64;
        for chain_min in 0..(6 * 60) {
            let chain = chain_min * minute;
            for off_min in 0..(3 * 60) {
                let off = off_min * minute;
                let c = super::pad_clock(chain, off);
                assert!(c <= ledger_clock_at(chain), "⛔ A-F311: chain {chain_min} min, offset {off_min} min: pad clock {c} is past the ledger {}", ledger_clock_at(chain));
                assert_eq!(c % SPEND_CLOCK_GRID_MS, 0, "⛔ a pad clock off the spend grid");
                if off >= WALLET_CLOCK_MARGIN_MS {
                    assert_eq!(c, spend_clock_floor(chain.saturating_sub(off)), "⛔ a pad from a margin-or-more offset lost its drawn clock");
                }
            }
        }
    }

    use super::*;

    /// ⭐⭐ SC9-PADS PIN — A PAD'S PARTS ARE A PAYMENT'S FORMS AND CAN NEVER BE ANOTHER PERSON'S: its tags are the K = 0 decoy list
    /// (lane 0 of every row its whole word, as a payment's two tags), a different word or bound is refused by the relation, no pad tag is a
    /// note's nullifier form for a note the test opens, its outputs are zero-value commitments in the packed field form (top byte
    /// zero, every lane < p), and its fee commitment opens to 0 and not to the flat fee.
    /// TWO-PARTY-REVIEWED: the producer makes the pad; the tie (row SC9-PADS-TIE) is the relation's checker, pinned here natively.
    #[test]
    fn sc9_pads_a_pad_is_a_payments_shape_and_never_another_persons() {
        let s = PadSecrets::of_seed(&[7u8; 32]);
        let word = (5u64 << usdm_decider::whir_rec_block::KEY_REFINE_BITS) | 9;
        let tags = pad_tags(&s, word).expect("a word in range");
        assert_eq!(tags.len(), PAD_TAGS, "⛔ a pad's width is not a payment's");
        // TEST-DEFECT (lane o1, 2026-12-01, A-F193): this line asserted row 1's lane 0 was `5 << KEY_REFINE_BITS` (the word with its
        // refining bits cleared), the claim tag's form before U1g'; the spend gate now publishes the whole word (`kw_o - tag1[0]`), so
        // the pin held the pads to a form no payment has, and pad-real told them apart by it (balanced accuracy 1.000 on real nodes).
        assert!(tags.iter().all(|t| t[0] == word), "⛔ a lane 0 is not its real form (the whole key word, as a payment's two tags)");
        assert!(pad_tags_hold(&s, &tags), "⛔ the pad's own list fails its relation");
        let mut moved = tags.clone();
        // TEST-DEFECT (lane o1, 2026-12-01): row 3 was out of range since PRIV-1 made a pad two tags (`cover::CANON_TX_TAGS`), so this pin
        // panicked ("the len is 2 but the index is 3") before asserting anything; the last row's decoy lane is perturbed instead
        moved[PAD_TAGS - 1][2] ^= 1;
        assert!(!pad_tags_hold(&s, &moved), "⛔ a tag off the decoy derivation held");
        assert!(!pad_tags_hold(&PadSecrets::of_seed(&[8u8; 32]), &tags), "⛔ another bound's relation held this list");
        assert!(pad_tags(&s, 1 << usdm_decider::whir_rec_block::KEY_WORD_BITS).is_none(), "⛔ a word past the key bits was made");
        // a note's nullifier is Poseidon(sk, leaf): a pad tag is never one for a note this test opens
        let nf = usdm_decider::nullifier_insert_air::poseidon_pair_native(s.sk[0], s.lc);
        assert!(tags.iter().all(|t| t[1..] != nf[1..]), "⛔ a pad tag took a nullifier's lanes");
        let cms = pad_output_cms(&s);
        for cm in &cms {
            let b = crate::spend_frontier::leaf_to_cm_bytes(*cm);
            assert_eq!(b[31], 0, "⛔ a pad commitment's top byte is not the packed form's");
            assert!(cm.iter().all(|&x| x < u64::from(<usdm_decider::hiding_decider::Fa4 as p3_field::PrimeField32>::ORDER_U32)), "⛔ a lane is not below p");
        }
        assert_ne!(cms[0], cms[1], "⛔ the two outputs share a key");
        assert_eq!(pad_fee_cm(&s), usdm_agg::pad_tie::pad_fee_cm_of(&s.fee_blind), "⛔ the fee commitment is not the tie's pad form");
        assert_eq!(pad_fee_cm(&s)[usdm_decider::whir_rec_block::FEE_CM_LANES..], [0u64; 8 - usdm_decider::whir_rec_block::FEE_CM_LANES], "⛔ the pad fee commitment's last lane is not zero (a real commitment's layout)");
        let note = pad_note(&cms[0]).expect("a KEM encapsulation");
        assert_eq!(&note[..crate::cover::CT_OFF], &crate::spend_frontier::leaf_to_cm_bytes(cms[0]), "⛔ the note does not carry its commitment in front");
    }

    /// ⭐⭐ SC9-PADS PIN — THE LEDGER'S PART CONSTANTS ARE THE TREE'S: a full part's slots and its tie's leaf count, as the ledger's
    /// door states them, equal usdm-agg's; the lane bound is the field's modulus.
    #[test]
    fn sc9_pads_the_ledgers_part_constants_are_the_trees() {
        assert_eq!(crate::block::PART_SLOTS, usdm_agg::tree_ssa::PART_PAYMENTS, "⛔ the door's slots are not a part's");
        assert_eq!(crate::block::TIED_LEAVES, usdm_agg::span_fold_ssa::tied_leaf_count(), "⛔ the door's leaf count is not the tie's");
        assert_eq!(u64::from(crate::block::LANE_P), u64::from(<usdm_decider::hiding_decider::Fa4 as p3_field::PrimeField32>::ORDER_U32), "⛔ the lane bound is not the modulus");
    }

    /// ⭐⭐ SC9-PADS PIN — THE NODE READS A PAD AS IT READS A PAYMENT: a pad body parses through the node's own tree-form reader
    /// (`spend_evidence::tree_evidence_of`: its blob is its statement's, its tuple, filing digest and clock read) into a statement
    /// whose spend tag, claim tag, outputs, leaf commitment and fee commitment are the pad's, and its clue list is the one canonical
    /// encoding (`oli::canonical_clue_records`). A reader that could not parse a pad, or parsed it differently, would publish the
    /// selector the design keeps private.
    /// TWO-PARTY-REVIEWED: the producer makes the pad; every holder of the body reads it with the node's one reader, pinned here.
    #[test]
    fn sc9_pads_the_node_reads_a_pad_as_a_payment() {
        let s = PadSecrets::of_seed(&[11u8; 32]);
        let d = |x: u64| -> Digest4 { core::array::from_fn(|i| x + i as u64) };
        let ctx = PadContext { word: 77 << usdm_decider::whir_rec_block::KEY_REFINE_BITS, end: d(100), now: d(200), r: d(300), epoch: 3, clock_ms: 1_800_000_000_000, weight: 4096, stamp_bits: 4, pair_units: 1, window_of: [9; 32] };
        let tx = pad_tx(&s, &ctx).expect("a pad");
        assert!(crate::spend_evidence::is_tree_form(&tx), "⛔ the pad is not in tree form");
        assert!(tx.stamp_work() >= ctx.stamp_bits, "⛔ the stamp was not ground");
        let outs: Vec<[u8; 32]> = (0..2).map(|i| tx.output_front(i).expect("an output")).collect();
        assert!(crate::oli::canonical_clue_records(&outs, &tx.note_clues).is_some_and(|r| r.len() == 2), "⛔ the clue list is not the canonical encoding");
        let (_, st) = crate::spend_evidence::tree_evidence_of(&tx).expect("⛔ the node's tree-form reader refused the pad");
        let tags = pad_tags(&s, ctx.word).expect("tags");
        assert_eq!((st.nf, st.t1), (tags[0], tags[1]), "⛔ the statement's tags are not the pad's");
        let cms = pad_output_cms(&s);
        assert_eq!((st.c0, st.c1), (cms[0], cms[1]), "⛔ the statement's outputs are not the pad's");
        assert_eq!((st.lc, st.fee_cm), (s.published_lc(), pad_fee_cm(&s)), "⛔ the statement's leaf or fee commitment is not the pad's");
        assert_eq!((st.absence.map(|a| a[0]), st.lc_b), (Some(s.lc), Some(s.lc_b)), "⛔ SAT-PRIV: the pad's two legs are not its statement's");
        // ⭐⭐ SC9-PAIR-LANE-COUNT: a pad carries 0, 1 or 2 pair outputs as a real send does, and reads back as the same two outputs
        for units in 0..=2u8 {
            let tx = pad_tx(&s, &PadContext { pair_units: units, ..ctx.clone() }).expect("a pad");
            assert_eq!(tx.pair_notes.len(), usize::from(units) * crate::faucet::PAIR_NOTE_BYTES, "⛔ the pad's pair units are not its draw");
            assert_eq!(tx.output_notes.len(), usize::from(2 - units) * crate::cover::PQ_NOTE_BYTES, "⛔ the pad's whole notes are not the rest");
            let (_, st) = crate::spend_evidence::tree_evidence_of(&tx).expect("⛔ the reader refused a pad with pair units");
            assert_eq!((st.c0, st.c1), (cms[0], cms[1]), "⛔ a pad with pair units states other outputs");
        }
    }

    /// ⭐⭐ SAT-PRIV step 4 — the stripped length holds a payment's two legs at their worst-case encoding (pin below).
    #[test]
    fn sat_priv_the_stripped_length_holds_a_two_leg_statement_at_its_worst_case() {
        // ⭐⭐ SAT-PRIV step 4 (lane o1, 2026-12-02): the worst-case statement — every lane a 5-byte varint (p − 1 < 2^31), the largest
        // epoch varint, its 32-byte anchor and its leg's leaf commit — fits the one stripped length, for a payment's two legs. RED at 192
        // (the length from before `CanonAbsence::lc`): 203 bytes a statement did not fit, so no pad and no tree form was made.
        // TWO-PARTY-REVIEWED: a pure length over one encoding; every node makes the same bytes (`tree_form_of`, `pad_tx`).
        let p_minus_1: u64 = 2_130_706_432; // the KoalaBear modulus (2^31 − 2^24 + 1) − 1: the largest canonical lane, a 5-byte varint
        let lanes: Digest4 = [p_minus_1; 8];
        let worst = crate::nf_sparse::CanonAbsence { proof: Vec::new(), end: lanes, now: lanes, r: lanes, epoch: u64::MAX, window_of: [0xFF; 32], lc: lanes };
        let one = postcard::to_allocvec(&worst).expect("encodes").len();
        assert!(one <= crate::spend_evidence::STRIPPED_STATEMENT_BYTES, "⛔ a worst-case statement ({one} B) exceeds the stripped length");
        let two = crate::spend_evidence::stripped_absence_bytes(&[worst.clone(), worst]).expect("⛔ a payment's two worst-case legs do not fit");
        assert_eq!(two.len(), 1 + 2 * crate::spend_evidence::STRIPPED_STATEMENT_BYTES, "one length for every two-leg body");
        assert!(one > 192, "CALIBRATION: the worst case does not fit the length from before CanonAbsence::lc");
    }

    /// ⛔⛔ PRIV-L2 STRIPPED-FIXED-LEN + STAMP-ONE-LENGTH + PRIV-L3 PAD-STATEMENT pin (lane o1, 2026-12-01): two pads whose stated
    /// statements differ in every varint's length (lanes of 1 byte against lanes of 5, epoch 3 against 300) carry the SAME absence
    /// bytes length and the same whole-body length, their stamps are 3-byte varints, the statement each states reads back whole
    /// (window anchor included) through the one reader every door uses, and the fill decodes as nothing. RED on e512dc55 at the rig:
    /// `uniform-shape` read 5 body shapes, `absence` 186-189 bytes (run 14).
    #[test]
    fn priv_l2_every_pad_carries_one_absence_length_one_stamp_length_and_its_stated_anchor() {
        let s = PadSecrets::of_seed(&[12u8; 32]);
        let small = |x: u64| -> Digest4 { core::array::from_fn(|i| x + i as u64) };
        let large = |x: u64| -> Digest4 { core::array::from_fn(|i| 2_000_000_000 + x + i as u64) };
        let base = PadContext { word: 77 << usdm_decider::whir_rec_block::KEY_REFINE_BITS, end: small(1), now: small(2), r: small(3), epoch: 3, clock_ms: 1_800_000_000_000, weight: 4096, stamp_bits: 4, pair_units: 1, window_of: [0; 32] };
        let other = PadContext { end: large(1), now: large(2), r: large(3), epoch: 300, window_of: [7; 32], ..base.clone() };
        let (a, b) = (pad_tx(&s, &base).expect("a pad"), pad_tx(&s, &other).expect("a pad"));
        let alen = |t: &crate::mempool::PqTx| postcard::to_allocvec(&t.nullifier_absence).expect("encodes").len();
        assert_eq!(alen(&a), alen(&b), "⛔ PRIV-L2: two pads carry absence fields of different lengths (their statements' varints)");
        assert_eq!(postcard::to_allocvec(&a).expect("encodes").len(), postcard::to_allocvec(&b).expect("encodes").len(), "⛔ PRIV-L2: two pad bodies differ in length");
        for t in [&a, &b] {
            assert_eq!(postcard::to_allocvec(&t.pow_stamp).expect("encodes").len(), 3, "⛔ STAMP-ONE-LENGTH: a stamp is not a 3-byte varint");
        }
        let read = |t: &crate::mempool::PqTx| crate::nf_sparse::canon_wrappers(t.nullifier_absence.first().expect("one witness"));
        let (ra, rb) = (read(&a), read(&b));
        // ⭐⭐ SAT-PRIV step 4 (lane o1, 2026-12-02): a pad states a payment's TWO legs (A and its dummy B), both stripped, exactly as a
        // payment's tree form does; the fill still decodes as no third statement. (Before step 4 one leg: `ra.len() == 1`, MEASURED red on
        // 441b80a6a, ntest45.)
        assert_eq!(ra.len(), 2, "⛔ a pad does not state exactly its two legs (or the fill decoded as a statement)");
        assert!(rb.iter().all(|l| (l.end, l.now, l.r, l.epoch, l.window_of) == (other.end, other.now, other.r, other.epoch, other.window_of)), "⛔ PAD-STATEMENT: a pad's two legs do not state one anchor");
        assert!(rb[1].proof.is_empty(), "⛔ a pad's leg B reads back with proof bytes");
        assert_eq!((rb[0].end, rb[0].now, rb[0].r, rb[0].epoch, rb[0].window_of), (other.end, other.now, other.r, other.epoch, other.window_of), "⛔ PAD-STATEMENT: the stated statement does not read back");
        assert!(rb[0].proof.is_empty(), "⛔ a stripped statement reads back with proof bytes");
        crate::spend_evidence::tree_evidence_of(&b).expect("⛔ the node's tree-form reader refused a pad stating a window anchor");
    }
}
