//! ⭐⭐ SOLSTICE SC9-PADS-TIE (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC9-PADS-TIE, THE STATEMENT") — THE PART'S TIE, its
//! native reference: what the part's top node proves in circuit, as plain functions the circuit is pinned against.
//!
//! A part's S slots each hold an EFFECTIVE PREIMAGE EP_i — a real payment's leaf preimage, or a pad's words in the same layout
//! (`tree_ssa::leaf_preimage` of the pad's statement). The tie binds what every holder sees (the S EPs, the part's listed payout
//! leaves, a commitment to its real count) to the part's tree proof, whose leaves are the real payments in front and the cached
//! dummies behind, with the selector (which slots are real) a witness only:
//! - the tree io T recomputed from leaf ios ℓ_i = io(EP_i) for a real slot, the dummy's leaf io for a pad slot, and the openings
//!   of the LIVE merges (a merge whose whole range is real: `tree_ssa::tie_pay_map`) equals the child proof's io;
//! - every pad slot's EP is a well-formed pad ([`pad_holds`]): its tags the K = 0 decoy list of its bound, its outputs zero-value
//!   commitments under its keys, its fee commitment gate J's commitment of 0;
//! - the payout leaves are `payout_leaf_of(o_m, live_m)` over the FULL list of the part's paid merges (a share when live, a
//!   zero-value note otherwise), so the listed openings and leaves state slots, never payments;
//! - the LAST listed leaf is the producer fee note `asset_note_cm(producer_fee_value(W), USDm, fee_sk)`, W = Σ s_i read through the
//!   selector in circuit (row SC9-PADS-FEES, the producer shape): the fees reach the producer as a hidden note, and nothing public
//!   reads W.
//! Its io ([`tie_io`]) is what a holder recomputes from the body alone: no selector, no T, no W.
//! AI RESISTANT (a) once in circuit: a lying producer needs a false statement to pass the tie (a pad's EP equal to a real leaf's io,
//! a payment's tags passing the decoy relation, a live merge over a dummy leaf). SCALE: per part, constant in nodes, width, height.

use crate::tree_ssa::{PaymentStatement, PayMap, Tree, PART_PAYMENTS};
use usdm_decider::hiding_decider::Fa4;
use usdm_decider::poseidon2_compress::Digest;
use p3_field::{PrimeCharacteristicRing, PrimeField32};

const RATE: usize = 8;
type Lanes = [Fa4; RATE];

/// Domain of a tie's io ("TIE1").
pub const TIE_DOMAIN: u32 = 0x5449_4531;

/// A pad slot's secrets as the tie reads them (the producer's `pad::PadSecrets`, the tags it made).
#[derive(Clone, Debug)]
pub struct PadWitness {
    pub bound: Digest,
    pub sk: [Digest; 2],
    pub fee_blind: Digest,
}

/// ⭐⭐ PRIV-1 (docs/PRIVACY-EVERY-LAYER-SPEC-20261126.md, DECIDED 3) — the tags a pad publishes: exactly a canon payment's, its spend
/// tag and its claim tag (`tree_ssa::parts` refuses any other list). MEASURED why it was 8: the decoy width, whose six decoy rows the
/// tie chained with PRODUCTION hashes (the 1.9M of the tie's 2.5M ops left after PAD-NATIVE); the chain checked a digest the canon
/// leaf no longer carries. FORMAT (Solstice).
pub const PAD_TAGS: usize = 2;

fn lanes(d: &Digest) -> Lanes {
    core::array::from_fn(|i| Fa4::from_u64(d[i]))
}

/// Does `st` (whose leaf preimage is a slot's EP) hold as the pad `pw` made? Its [`PAD_TAGS`] tags are the first rows of the K = 0
/// list of `pw.bound` with row 0 the lane-0 word and row 1 that word's bucket on top (`nf_sparse_air::cover_tags_in_bucket`, the decoy form
/// `Poseidon(bound, m_slot)`), its spend tag and claim tag are rows 0 and 1, its outputs are `asset_note_cm(0, USDM, sk_j)` and its
/// fee commitment is `fee_commitment(0, fee_blind)`.
#[must_use]
/// ⭐⭐ PAD-NATIVE (lane speed5-b4, 2026-11-26; docs/SOLSTICE-M22-DEEP-AUDIT-20261126.md PADS-TIE-HANG) — A PAD'S OWN DERIVATIONS ON
/// THE SSA ROW'S PERMUTATION. MEASURED why: the tie spent 8,976,690 of its 9,585,409 ops on the pad checks, ≈ 38 PRODUCTION Poseidon2
/// compressions a pad, each ≈ 7,900 multiply-adds (`prod_perm_ssa`), because the row's permutation is another instance. A pad's tags,
/// outputs and fee commitment are read by nobody but the tie (a pad is never spent, and its secrets are the producer's), so they are
/// derived with the row's own compression (`ssa::comp_native`, one row a hash in circuit). SOUND: a pad tag still cannot equal a real
/// note's nullifier tag (a collision across two independent permutation instances is as negligible as within one), and the tie still
/// proves every pad's two tags, two outputs and fee from its secrets. PRIVATE: each value is pseudorandom without the pad's secrets,
/// as a real payment's are. ⭐⭐ PRIV-1: no tag chain is left (the canon leaf carries no cover digest). FORMAT (Solstice).
#[must_use]
pub fn pad_compress(a: &Digest, b: &Digest) -> Digest {
    let l: [Fa4; 8] = core::array::from_fn(|i| Fa4::from_u64(a[i]));
    let r: [Fa4; 8] = core::array::from_fn(|i| Fa4::from_u64(b[i]));
    let o = crate::ssa::comp_native(&l, &r);
    core::array::from_fn(|i| u64::from(o[i].as_canonical_u32()))
}

/// A pad's `n` tags under key word `word`: row k's lanes 1..7 are `pad_compress(pad_compress(bound, D_k), pad_compress(bound, D_k'))`
/// (the decoy domains `nf_sparse_air::cover_decoy_domains`), and EVERY row's lane 0 the whole word — a real payment's form: its spend
/// tag's lane 0 is the spent note's key word (`tree_ssa` U1) and so is its claim tag's (`whir_rec_block` U1g': `kw_o - tag1[0]`, the
/// whole 24-bit word, its 11 refining bits included).
/// ⛔⛔ A-F193 (lane o1, 2026-12-01): row 1 stated the word with its refining bits CLEARED (the claim tag's form before U1g'), so every
/// pad's tag 1 began with byte 0 and a real payment's with the word's low byte. MEASURED: `pad-real` on a25044885 read 7 payments and
/// 3911 pads and the rule "tag1 first" told them apart at balanced accuracy 1.000 held out — a block's payment count, public. The
/// in-circuit tie leaves lane 0 free (`tie_builder` binds lanes 1..7), so this rule is the whole form; `pad_holds` reads it.
/// FORMAT (Solstice): a pad's tag 1 lane 0. Pinned: `a_f193_every_pad_tag_states_the_whole_key_word_as_a_payment_does`.
#[must_use]
pub fn pad_tags_of(bound: &Digest, word: u64, n: usize) -> Vec<Digest> {
    (0..n)
        .map(|k| {
            let (da, db) = usdm_decider::nf_sparse_air::cover_decoy_domains(k as u64);
            let mut t = pad_compress(&pad_compress(bound, &da), &pad_compress(bound, &db));
            t[0] = word;
            t
        })
        .collect()
}

/// A pad's zero-value output under key `sk`: `pad_compress(value(0), pad_compress(USDm, sk))`, the asset note's layout on the row's
/// permutation.
#[must_use]
pub fn pad_output_cm(sk: &Digest) -> Digest {
    use usdm_decider::whir_rec_block::{note_value_lanes, USDM_ASSET_TAG};
    use usdm_decider::poseidon2_compress::lanes_of;
    pad_compress(&lanes_of(&note_value_lanes(0)), &pad_compress(&lanes_of(&USDM_ASSET_TAG), sk))
}

/// A pad's fee commitment: `pad_compress([0], pad_compress(fee_blind, [FEEB]))`, its first 7 lanes (lane 7 zero, a real commitment's
/// layout).
#[must_use]
pub fn pad_fee_cm_of(fee_blind: &Digest) -> Digest {
    use usdm_decider::whir_rec_block::{FEE_BLIND_DOMAIN, FEE_CM_LANES};
    use usdm_decider::poseidon2_compress::lanes_of;
    let mut c = pad_compress(&lanes_of(&[0]), &pad_compress(fee_blind, &lanes_of(&[FEE_BLIND_DOMAIN])));
    c[FEE_CM_LANES..].iter_mut().for_each(|x| *x = 0);
    c
}

pub fn pad_holds(st: &PaymentStatement, pw: &PadWitness) -> bool {
    use usdm_decider::whir_rec_block::KEY_WORD_BITS;
    let Some(first) = st.tags.first() else { return false };
    let word = first[0];
    if word >= 1 << KEY_WORD_BITS || st.tags.len() != PAD_TAGS {
        return false;
    }
    let want = pad_tags_of(&pw.bound, word, st.tags.len());
    want == st.tags
        && st.nf == want[0]
        && st.t1 == want[1]
        && st.c0 == pad_output_cm(&pw.sk[0])
        && st.c1 == pad_output_cm(&pw.sk[1])
        && st.fee_cm == pad_fee_cm_of(&pw.fee_blind)
}

/// ⭐⭐ SC9-PADS-FEES, THE PRODUCER SHAPE (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "THE FEE COMMITTEE IS WITHDRAWN") — the value
/// of a part's PRODUCER FEE NOTE when `w` of its slots are real: every real payment's flat fee (`PROTOCOL_FEE_ATOMIC`, the verifier's
/// constant) less the proving shares the part's live merges pay (`PAYOUT_SHARE` each, `tree_ssa::live_paid_merges`). A function of
/// `w` alone, so the note's value hides the count as every note value hides its amount; nothing public reads it.
/// Conservation: the part's winners pay F·w; its listed leaves create SHARE·L(w) + this, exactly F·w (L(w) ≤ w − 1 and SHARE < F,
/// so it is never negative). AI RESISTANT (a): the tie proves this value in circuit from the selector, never from a stated count.
#[must_use]
pub fn producer_fee_value(w: usize) -> u64 {
    use usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC;
    let live = crate::tree_ssa::tree_of(PART_PAYMENTS)
        .map_or(0, |t| crate::tree_ssa::live_paid_merges(&t, w).iter().filter(|(_, l)| *l).count() as u64);
    (PROTOCOL_FEE_ATOMIC * w as u64).saturating_sub(crate::span_fold_ssa::PAYOUT_SHARE * live)
}

/// The producer fee note's commitment: `asset_note_cm(producer_fee_value(w), USDm, sk)` — a note under the producer's one-time key
/// `sk`, the same form as every other note (a payout leaf, a pad's zero-value output).
#[must_use]
pub fn producer_fee_leaf(w: usize, sk: &Digest) -> Lanes {
    use usdm_decider::whir_rec_block::{asset_note_cm, USDM_ASSET_TAG};
    lanes(&asset_note_cm(producer_fee_value(w), USDM_ASSET_TAG, *sk))
}

/// THE TIE'S IO, as every holder recomputes it from the body: `sponge(TIE_DOMAIN ‖ S ‖ sponge(EP_0 ‖ … ‖ EP_{S−1}) ‖ the listed
/// leaves)`. `eps` are the S slots' effective preimages in slot order; `leaves` the part's listed leaves: its paid merges' payout
/// leaves in level order, then the producer fee leaf ([`producer_fee_leaf`]) — `tied_leaf_count` of them.
#[must_use]
pub fn tie_io(eps: &[Vec<Fa4>], leaves: &[Lanes]) -> Lanes {
    let all: Vec<Fa4> = eps.iter().flatten().copied().collect();
    let ep_digest = crate::tree_ssa::sponge_words(&all);
    let mut words = vec![Fa4::from_u32(TIE_DOMAIN), Fa4::from_u64(eps.len() as u64)];
    words.extend_from_slice(&ep_digest);
    words.extend(leaves.iter().flatten().copied());
    crate::tree_ssa::sponge_words(&words)
}

/// The part's PAYOUT LEAVES under `w` front-packed reals: for each of the part tree's paid merges in level order, the leaf of its
/// listed opening worth one share when the merge is live (its whole range real), a zero-value note otherwise. `None` when
/// `openings` is not one a paid merge.
#[must_use]
pub fn tie_payout_leaves(t: &Tree, openings: &[Lanes], w: usize) -> Option<Vec<Lanes>> {
    let live = crate::tree_ssa::live_paid_merges(t, w);
    (live.len() == openings.len()).then(|| live.iter().zip(openings).map(|((_, l), o)| crate::span_fold_ssa::payout_leaf_of(o, u64::from(*l))).collect())
}

/// ⭐⭐ THE TIE, NATIVELY — does a part's body tie to the tree io `child_io` its proof states? `slots` are the S slots in order,
/// each `Ok(st)` a real payment (its EP is `leaf_preimage(st)`) or `Err((st, pw))` a pad (its EP `leaf_preimage(st)`, `pw` its
/// secrets); reals must all come first (the producer's plan). Checks: every pad holds ([`pad_holds`]); the tree io from leaf ios
/// (a real slot's own, a pad slot the dummy's) under the live openings equals `child_io`. Returns the tie's io over the EPs,
/// the payout leaves and the producer fee leaf under `fee_sk`, or `None` where any check fails.
#[allow(clippy::type_complexity)]
#[must_use]
/// ⭐⭐ OBJ-ROOM: `slots` are the part's first `PART_PAYMENTS − held` slots; the last `held` are HELD (the dummy leaf and the dummy's
/// preimage as their EP, no pad).
pub fn tie_native(
    slots: &[Result<PaymentStatement, (PaymentStatement, PadWitness)>],
    held: usize,
    openings: &[Lanes],
    fee_sk: &Digest,
    child_io: &Lanes,
) -> Option<Lanes> {
    if held > HELD_MAX || slots.len() + held != PART_PAYMENTS {
        return None;
    }
    let w = slots.iter().take_while(|s| s.is_ok()).count();
    if slots[w..].iter().any(Result::is_ok) {
        return None;
    }
    // DUMMY-NATIVE: the dummy's statement, never its proof (this runs in every door that ties a part)
    let dummy_io = crate::tree_ssa::leaf_io(crate::tree_ssa::dummy_statement()?).ok()?;
    let mut eps = Vec::with_capacity(PART_PAYMENTS);
    let mut ios = Vec::with_capacity(PART_PAYMENTS);
    for s in slots {
        match s {
            Ok(st) => {
                ios.push(crate::tree_ssa::leaf_io(st).ok()?);
                eps.push(crate::tree_ssa::leaf_preimage(st).ok()?);
            }
            Err((st, pw)) => {
                if !pad_holds(st, pw) {
                    return None;
                }
                ios.push(dummy_io);
                eps.push(crate::tree_ssa::leaf_preimage(st).ok()?);
            }
        }
    }
    for _ in 0..held {
        ios.push(dummy_io);
        eps.push(crate::tree_ssa::dummy_preimage()?.clone());
    }
    let t = crate::tree_ssa::tree_of(PART_PAYMENTS)?;
    let pay: PayMap = crate::tree_ssa::tie_pay_map(&t, openings, w)?;
    if crate::tree_ssa::tree_io_of_leaf_ios(&t, &ios, &pay)? != *child_io {
        return None;
    }
    let mut leaves = tie_payout_leaves(&t, openings, w)?;
    leaves.push(producer_fee_leaf(w, fee_sk));
    Some(tie_io(&eps, &leaves))
}

// ───────────────────────────── the tie in circuit (each step pinned against `tie_native` above) ─────────────────────────────

use crate::ssa::{Addr, Builder, Ext};

/// A pad slot's in-circuit witness: its [`PAD_TAGS`] tags and its secrets.
#[derive(Clone, Debug)]
pub struct PadIn {
    pub tags: Vec<Digest>,
    pub pw: PadWitness,
}

/// What the tie node proves over, for one part: its child (the part's payments tree root: kind, carried claims, proof, io), the
/// slots' EPs, the selector, each pad slot's witness, the part tree's FULL opening list (level order) and the count's blind.
/// The verifier's statement-only build passes the same shape with no values (`with_values = false`).
#[derive(Clone, Debug)]
pub struct TieInputs<'a> {
    /// ⭐ ROOT-COST-1 (2026-11-27, docs/PROOF-STACK-WASTE-DEEP-AUDIT-20261127.md) — the part tree's TOP-LEVEL children (the subtree
    /// roots its top merge would verify), verified here directly: the part root is never proved, and phase 3 binds each child's io
    /// to the digest it recomputes for that subtree.
    pub children: Vec<TieChild<'a>>,
    pub eps: Vec<Vec<Fa4>>,
    pub sel: Vec<bool>,
    pub pads: Vec<Option<PadIn>>,
    pub openings: Vec<Lanes>,
    /// the producer fee note's one-time key (a witness only)
    pub fee_sk: Digest,
    /// ⭐⭐ OBJ-ROOM — the part's trailing HELD slots ([`HELD_MAX`] at most; 0 for every part but the block's first): each the dummy
    /// leaf, selector 0, its EP the dummy's preimage (asserted), no pad check — the lane cells the block's objects' tags ride. A
    /// public SHAPE parameter (the tie's kind names it, [`tie_kind`]), never a witness.
    pub held: usize,
}

/// ⭐ ROOT-COST-1 — one child of a tie: a top-level subtree root of the part tree (its kind, carried claims, proof and io).
#[derive(Clone, Debug)]
pub struct TieChild<'a> {
    pub kind: crate::tree_ssa::Kind,
    pub claims: Vec<crate::tree_ssa::ProgClaim>,
    pub proof: Option<&'a [u8]>,
    pub io: Lanes,
}

/// ⭐⭐ OBJ-ROOM — the most held slots a part's tie admits: every slot (a part whose whole lane is its block's objects' room).
pub const HELD_MAX: usize = PART_PAYMENTS;

fn ext(a: Addr) -> Ext {
    crate::absence_ssa::base(a)
}

fn kext(b: &mut Builder, v: Fa4) -> Ext {
    ext(b.konst(v))
}

fn boolean(b: &mut Builder, x: Ext) {
    let nx = b.sub(Ext::ZERO, x);
    b.assert_mul_add_zero(x, x, nx);
}

/// `sel · (x − y) = 0` lane by lane (a check that binds only where `sel` is 1).
fn assert_eq_where(b: &mut Builder, sel: Ext, x: &[Addr], y: &[Ext]) {
    for (xa, ye) in x.iter().zip(y) {
        let d = b.sub(ext(*xa), *ye);
        b.assert_mul_add_zero(sel, d, Ext::ZERO);
    }
}

fn digest_ext(b: &mut Builder, d: &Digest) -> [Ext; 8] {
    core::array::from_fn(|l| kext(b, Fa4::from_u64(d[l])))
}

fn compress(b: &mut Builder, l: [Ext; 8], r: [Ext; 8]) -> [Ext; 8] {
    crate::prod_perm_ssa::production_compress(b, l, r)
}

/// ⭐⭐ PAD-NATIVE — [`pad_compress`] in circuit: one row of the SSA's own permutation (the first 8 lanes of `perm(l ‖ r)`, exactly
/// `ssa::comp_native`). `l` and `r` are base-field values (lane 0 of each `Ext`).
fn ncompress(b: &mut Builder, l: [Ext; 8], r: [Ext; 8]) -> [Ext; 8] {
    let inp: [Addr; crate::ssa::WIDTH] = core::array::from_fn(|i| if i < 8 { l[i].0[0] } else { r[i - 8].0[0] });
    let out = b.perm(inp);
    core::array::from_fn(|i| ext(out[i]))
}

/// The tie node's program over a child of `child_kind`, with its witness when `with_values` (the prover's build), and the claims
/// it carries. Mirrors [`tie_native`] step for step; its statement is [`tie_io`] then the claims' digest (a merge's form).
pub fn tie_builder(inp: &TieInputs<'_>, with_values: bool) -> Result<(Builder, Vec<crate::tree_ssa::ProgClaim>), String> {
    use usdm_decider::poseidon2_compress::lanes_of;
    use usdm_decider::whir_rec_block::{note_value_lanes, FEE_BLIND_DOMAIN, USDM_ASSET_TAG};
    let s_n = PART_PAYMENTS;
    let l_n = crate::tree_ssa::canon_leaf_len().ok_or("the canon leaf has no preimage length")?;
    let (o0, o1, nfo, t1o) = crate::tree_ssa::SPEND_BIND_OFFSETS;
    let fee_at = 49 + 1; // the clock digest's lanes 1..7 (SC9-FEE-COMMIT): words 50..56
    if inp.eps.len() != s_n || inp.sel.len() != s_n || inp.pads.len() != s_n || inp.eps.iter().any(|e| e.len() != l_n) {
        return Err("a tie is over a full part's slots, each a canon preimage".into());
    }
    // ⭐⭐ OBJ-ROOM: the last `held` slots are held — never real, never a pad (a prover handing either makes no tie)
    let h0 = s_n.checked_sub(inp.held).filter(|_| inp.held <= HELD_MAX).ok_or("a tie holds at most its part's slots")?;
    if with_values && (h0..s_n).any(|i| inp.sel[i] || inp.pads[i].is_some()) {
        return Err("a held slot is the dummy: no real payment and no pad".into());
    }
    let dummy_pre = crate::tree_ssa::dummy_preimage().ok_or("the dummy payment is not built")?.clone();
    let t = crate::tree_ssa::tree_of(s_n).ok_or("no part tree")?;
    let keys = crate::tree_ssa::paid_merges(&t);
    if inp.openings.len() != keys.len() {
        return Err("a tie lists one opening a paid merge of the part".into());
    }
    // DUMMY-NATIVE: the dummy's statement, never its proof
    let dummy_io = crate::tree_ssa::leaf_io(crate::tree_ssa::dummy_statement().ok_or("the dummy statement is not built")?)?;
    let gate = crate::ssa_inner::ssa_gate_program().ok_or("the universal gate does not trace")?;
    let z = |v: Fa4| if with_values { v } else { Fa4::ZERO };
    let zb = |v: bool| if with_values && v { Fa4::ONE } else { Fa4::ZERO };
    let mut b = Builder::new();
    let mut groups: std::collections::BTreeMap<crate::tree_ssa::Kind, Vec<crate::fold_claims::Claim>> = std::collections::BTreeMap::new();
    eprintln!("[tie-ops] before phase 1: {} ops", b.ops.len()); // PADS-TIE-HANG diagnosis: where the ops go
    // (1) ⭐ ROOT-COST-1: the part tree's top-level children, each verified in circuit at its io (the part root is never proved)
    let mut child_ios: Vec<Vec<Addr>> = Vec::with_capacity(inp.children.len());
    for c in &inp.children {
        let prog = crate::tree_ssa::cached(&c.kind).ok_or("a child's program is not built")?;
        let io = b.load(&c.io.map(z));
        crate::tree_ssa::emit_kid_at(&mut b, &gate, &c.kind, &prog, &io, &c.claims, c.proof, with_values, &mut groups)?;
        child_ios.push(io);
    }
    // the slots' EPs and the selector (boolean, front-packed: s_{i+1} ≤ s_i)
    let eps: Vec<Vec<Addr>> = inp.eps.iter().map(|e| b.load(&e.iter().map(|x| z(*x)).collect::<Vec<_>>())).collect();
    // ⭐⭐ OBJ-ROOM: a held slot's selector is the CONSTANT 0 (no witness), and its EP is the dummy's preimage, lane by lane
    let sel: Vec<Ext> = inp.sel.iter().enumerate().map(|(i, s)| if i >= h0 { Ext::ZERO } else { ext(b.load(&[zb(*s)])[0]) }).collect();
    for e in &eps[h0..] {
        for (a, d) in e.iter().zip(&dummy_pre) {
            let k = kext(&mut b, *d);
            b.assert_eq(ext(*a), k);
        }
    }
    for i in 0..s_n {
        boolean(&mut b, sel[i]);
        if i + 1 < s_n {
            let ns = b.sub(Ext::ONE, sel[i]);
            b.assert_mul_add_zero(ns, sel[i + 1], Ext::ZERO);
        }
    }
    eprintln!("[tie-ops] before phase 2: {} ops", b.ops.len()); // PADS-TIE-HANG diagnosis: where the ops go
    // (2) the leaf ios: ℓ_i = dummy + s_i·(io(EP_i) − dummy)
    let dummy: [Ext; 8] = core::array::from_fn(|l| kext(&mut b, dummy_io[l]));
    let leaf_ios: Vec<[Addr; 8]> = (0..s_n)
        .map(|i| {
            let sp = crate::tree_ssa::sponge_addrs(&mut b, &eps[i]);
            core::array::from_fn(|l| {
                let d = b.sub(ext(sp[l]), dummy[l]);
                b.mul_add(sel[i], d, dummy[l]).0[0]
            })
        })
        .collect();
    eprintln!("[tie-ops] before phase 3: {} ops", b.ops.len()); // PADS-TIE-HANG diagnosis: where the ops go
    // (3) T recomputed up the part tree: a merge absorbs each listed opening times f_m (its last leaf's selector)
    let opens: Vec<[Addr; 8]> = inp.openings.iter().map(|o| b.load(&o.map(z)).try_into().expect("eight lanes")).collect();
    let live: Vec<Ext> = keys.iter().map(|k| crate::tree_ssa::last_leaf_of_key(&t, *k).map_or(Ext::ZERO, |ll| sel[ll])).collect();
    let paid: Vec<[Addr; 8]> = (0..keys.len()).map(|m| core::array::from_fn(|l| b.mul(live[m], ext(opens[m][l])).0[0])).collect();
    fn walk(b: &mut Builder, t: &Tree, leaf_ios: &[[Addr; 8]], keys: &[(usize, usize)], paid: &[[Addr; 8]]) -> Option<[Addr; 8]> {
        match t {
            Tree::Leaf(i) => leaf_ios.get(*i).copied(),
            Tree::Ledger(_) => None,
            Tree::Merge(cs) => {
                let mut words = Vec::new();
                for c in cs {
                    words.extend_from_slice(&walk(b, c, leaf_ios, keys, paid)?);
                }
                if cs.len() < 2 {
                    words.extend_from_slice(&[crate::ssa::ZERO; 8]);
                } else {
                    let (h, first) = crate::tree_ssa::merge_key_of(cs);
                    for j in 0..cs.len() - 1 {
                        match keys.iter().position(|k| *k == (h, first + j)) {
                            Some(m) => words.extend_from_slice(&paid[m]),
                            None => words.extend_from_slice(&[crate::ssa::ZERO; 8]),
                        }
                    }
                }
                Some(crate::tree_ssa::sponge_addrs(b, &words))
            }
        }
    }
    // ⭐ ROOT-COST-1: each top-level subtree recomputed from the slots binds the child verified for it in phase 1 (the top merge's
    // own sponge is never needed: the tie's io names the slots' EPs and the payout leaves, never the part root)
    let crate::tree_ssa::Tree::Merge(top) = &t else { return Err("a part tree is a merge".into()) };
    if top.len() != child_ios.len() {
        return Err("a tie verifies one child a top-level subtree of its part".into());
    }
    for (sub, io) in top.iter().zip(&child_ios) {
        let d = walk(&mut b, sub, &leaf_ios, &keys, &paid).ok_or("a part subtree did not recompute")?;
        for l in 0..RATE {
            b.assert_eq(ext(d[l]), ext(io[l]));
        }
    }
    eprintln!("[tie-ops] before phase 4: {} ops", b.ops.len()); // PADS-TIE-HANG diagnosis: where the ops go
    // (4) every pad slot well formed, each check under (1 − s_i)
    let tconst = digest_ext(&mut b, &lanes_of(&USDM_ASSET_TAG));
    let v0 = digest_ext(&mut b, &lanes_of(&note_value_lanes(0)));
    let vs = digest_ext(&mut b, &lanes_of(&note_value_lanes(crate::span_fold_ssa::PAYOUT_SHARE)));
    let fbd = digest_ext(&mut b, &lanes_of(&[FEE_BLIND_DOMAIN]));
    let f0 = digest_ext(&mut b, &lanes_of(&[0]));
    // ⭐⭐ OBJ-ROOM: a held slot is no pad (its EP is the dummy's, asserted above)
    for i in 0..h0 {
        let ns = b.sub(Ext::ONE, sel[i]);
        let pin = inp.pads[i].as_ref().filter(|_| with_values);
        let ld = |b: &mut Builder, d: Option<&Digest>| -> [Ext; 8] {
            let v: Vec<Fa4> = (0..8).map(|l| d.map_or(Fa4::ZERO, |x| Fa4::from_u64(x[l]))).collect();
            let a = b.load(&v);
            core::array::from_fn(|l| ext(a[l]))
        };
        let bound = ld(&mut b, pin.map(|p| &p.pw.bound));
        let sk0 = ld(&mut b, pin.map(|p| &p.pw.sk[0]));
        let sk1 = ld(&mut b, pin.map(|p| &p.pw.sk[1]));
        let fblind = ld(&mut b, pin.map(|p| &p.pw.fee_blind));
        // ⭐⭐ PRIV-1: a pad publishes its two tags (a canon payment's shape, `tree_ssa::parts`): no decoy rows, no tag chain
        let tags: Vec<[Ext; 8]> = (0..PAD_TAGS).map(|k| ld(&mut b, pin.and_then(|p| p.tags.get(k)))).collect();
        for (k, tg) in tags.iter().enumerate() {
            // lanes 1..7 the decoy cover_tag_native(bound, k) = compress(compress(bound, [k, D]), compress(bound, [k, D ⊕ 1]))
            let (da_n, db_n) = usdm_decider::nf_sparse_air::cover_decoy_domains(k as u64);
            let da = digest_ext(&mut b, &da_n);
            let db = digest_ext(&mut b, &db_n);
            // ⭐⭐ PAD-NATIVE: on the row's own permutation, one row a hash (`pad_tags_of`)
            let dk = ncompress(&mut b, bound, da);
            let dm = ncompress(&mut b, bound, db);
            let decoy = ncompress(&mut b, dk, dm);
            // ⛔ SOUND-SPENDGATE-FREE-PERM: a published decoy is its compression FOLDED (`whir_rec_block::fold_tag_lanes`: lane 1 =
            // lanes 1 + 0), the form `cover_tag_native` makes. MEASURED why: unfolded here, every pad's tie failed ("the payments root
            // did not prove", the one-node rig at 10b54c84, 1,181 slots)
            for l in 1..8 {
                let d = b.sub(tg[l], decoy[l]);
                b.assert_mul_add_zero(ns, d, Ext::ZERO);
            }
        }
        let ep = &eps[i];
        assert_eq_where(&mut b, ns, &ep[nfo..nfo + 8], &tags[0]);
        assert_eq_where(&mut b, ns, &ep[t1o..t1o + 8], &tags[1]);
        // ⭐⭐ PAD-NATIVE: the outputs and the fee commitment on the row's permutation (`pad_output_cm`, `pad_fee_cm_of`)
        for (sk, off) in [(sk0, o0), (sk1, o1)] {
            let inner = ncompress(&mut b, tconst, sk);
            let cm = ncompress(&mut b, v0, inner);
            assert_eq_where(&mut b, ns, &ep[off..off + 8], &cm);
        }
        let fb = ncompress(&mut b, fblind, fbd);
        let fc = ncompress(&mut b, f0, fb);
        assert_eq_where(&mut b, ns, &ep[fee_at..fee_at + 7], &fc[..7]);
    }
    eprintln!("[tie-ops] before phase 5: {} ops", b.ops.len()); // PADS-TIE-HANG diagnosis: where the ops go
    // (5) the payout leaves: payout_leaf_of(o_m, f_m) = compress(value(share · f_m), compress(USDm, o_m))
    let mut leaves: Vec<Addr> = Vec::with_capacity(8 * keys.len());
    for m in 0..keys.len() {
        let v: [Ext; 8] = core::array::from_fn(|l| {
            let d = b.sub(vs[l], v0[l]);
            b.mul_add(live[m], d, v0[l])
        });
        let o: [Ext; 8] = core::array::from_fn(|l| ext(opens[m][l]));
        let inner = compress(&mut b, tconst, o);
        let leaf = compress(&mut b, v, inner);
        leaves.extend(leaf.iter().map(|e| e.0[0]));
    }
    eprintln!("[tie-ops] before phase 6: {} ops", b.ops.len()); // PADS-TIE-HANG diagnosis: where the ops go
    // (6) the producer fee leaf: asset_note_cm(producer_fee_value(W), USDm, fee_sk) with W = Σ s_i read through the selector, never
    // stated. Front-packed, the indicator of W = k is e_0 = 1 − s_0, e_k = s_{k−1} − s_k (0 < k < S), e_S = s_{S−1}: LINEAR in the
    // selector (s_k ≤ s_{k−1}), exactly one of them 1. The value's limbs are Σ_k e_k · limbs(producer_fee_value(k)), a table of
    // constants, so no range check is needed and the value is the native one for every W.
    let ind: Vec<Ext> = (0..=s_n)
        .map(|k| match k {
            0 => b.sub(Ext::ONE, sel[0]),
            k if k == s_n => sel[s_n - 1],
            k => b.sub(sel[k - 1], sel[k]),
        })
        .collect();
    let vtab: Vec<[u64; 8]> = (0..=s_n).map(|k| lanes_of(&note_value_lanes(producer_fee_value(k)))).collect();
    let fv: [Ext; 8] = core::array::from_fn(|l| {
        let mut acc = Ext::ZERO;
        for (k, e) in ind.iter().enumerate() {
            if vtab[k][l] != 0 {
                let c = kext(&mut b, Fa4::from_u64(vtab[k][l]));
                acc = b.mul_add(*e, c, acc);
            }
        }
        acc
    });
    let fsk: [Ext; 8] = {
        let a = b.load(&(0..8).map(|l| z(Fa4::from_u64(inp.fee_sk[l]))).collect::<Vec<_>>());
        core::array::from_fn(|l| ext(a[l]))
    };
    let finner = compress(&mut b, tconst, fsk);
    let fee_leaf = compress(&mut b, fv, finner);
    leaves.extend(fee_leaf.iter().map(|e| e.0[0]));
    eprintln!("[tie-ops] before phase 7: {} ops", b.ops.len()); // PADS-TIE-HANG diagnosis: where the ops go
    // (7) the io: sponge(TIE_DOMAIN ‖ S ‖ sponge(EPs) ‖ the listed leaves, the fee leaf last)
    let all: Vec<Addr> = eps.iter().flatten().copied().collect();
    let ep_d = crate::tree_ssa::sponge_addrs(&mut b, &all);
    let mut iow = vec![b.konst(Fa4::from_u32(TIE_DOMAIN)), b.konst(Fa4::from_u64(s_n as u64))];
    iow.extend_from_slice(&ep_d);
    iow.extend_from_slice(&leaves);
    let io_d = crate::tree_ssa::sponge_addrs(&mut b, &iow);
    let (claims, out_lanes) = crate::tree_ssa::fold_kid_groups(&mut b, &groups, with_values)?;
    let cd_d = crate::tree_ssa::sponge_addrs(&mut b, &out_lanes);
    let vals: Vec<Fa4> = io_d.iter().chain(&cd_d).map(|&a| if with_values { b.val(a) } else { Fa4::ZERO }).collect();
    let st = b.public_vals(&vals);
    for l in 0..2 * RATE {
        let d = if l < RATE { io_d[l] } else { cd_d[l - RATE] };
        b.assert_eq(ext(d), ext(st[l]));
    }
    Ok((b, claims))
}

/// The tie's kind over a child of `child` with `held` held slots (⭐⭐ OBJ-ROOM: `PartTie` at 0, `PartTieHeld` past it).
#[must_use]
pub fn tie_kind(children: &[crate::tree_ssa::Kind], held: usize) -> crate::tree_ssa::Kind {
    if held == 0 {
        crate::tree_ssa::Kind::PartTie(children.to_vec())
    } else {
        crate::tree_ssa::Kind::PartTieHeld(children.to_vec(), held)
    }
}


/// The tie's statement-only program over a child of `child` with `held` held slots, built once and kept in the program cache by its
/// kind.
/// O1-FOOTPRINT-REVIEWED: one program a (child kind, held) pair — a part root's kinds are a fixed set and held is at most
/// `HELD_MAX` (32): a constant set of programs in the bounded, trimmed program cache; nothing on disk.
pub fn tie_program(children: &[crate::tree_ssa::Kind], held: usize) -> Result<std::sync::Arc<crate::ssa::Program>, String> {
    if held > HELD_MAX {
        return Err("a tie holds at most its part's slots".into());
    }
    let kind = tie_kind(children, held);
    if let Some(p) = crate::tree_ssa::cached(&kind) {
        return Ok(p);
    }
    let shell_children: Vec<TieChild<'_>> = children
        .iter()
        .map(|child| TieChild {
            kind: child.clone(),
            claims: crate::tree_ssa::carried(child)
                .into_iter()
                .map(|kk| {
                    let n = crate::tree_ssa::cached(&kk).map_or(0, |p| p.nvars);
                    crate::tree_ssa::ProgClaim { kind: kk, y: vec![[0; 4]; n], v: vec![[0; 4]; crate::ssa::NFIXED] }
                })
                .collect(),
            proof: None,
            io: [Fa4::ZERO; RATE],
        })
        .collect();
    let l_n = crate::tree_ssa::canon_leaf_len().ok_or("the canon leaf has no preimage length")?;
    let keys = crate::tree_ssa::paid_merges(&crate::tree_ssa::tree_of(PART_PAYMENTS).ok_or("no part tree")?).len();
    let shell = TieInputs {
        children: shell_children,
        eps: vec![vec![Fa4::ZERO; l_n]; PART_PAYMENTS],
        sel: vec![false; PART_PAYMENTS],
        pads: vec![None; PART_PAYMENTS],
        openings: vec![[Fa4::ZERO; RATE]; keys],
        fee_sk: [0; 8],
        held,
    };
    let t_build = std::time::Instant::now(); // A-F213G: the op build's own share (only the layout was timed)
    let (b, _) = tie_builder(&shell, false)?;
    // PADS-TIE-HANG diagnosis (lane speed5-b4, 2026-11-26): the tie's program size before its layout (a stack sample showed the
    // layout running for over an hour); public program structure only
    eprintln!(
        "[tie] laying the tie program: {} ops built in {} ms, {} public, held {held}",
        b.ops.len(),
        t_build.elapsed().as_millis(),
        b.public.len()
    );
    let t_lay = std::time::Instant::now();
    let (_, prog) = crate::ssa::lay(&b)?;
    eprintln!("[tie] laid in {} ms: {} rows, nvars {}", t_lay.elapsed().as_millis(), prog.rows, prog.nvars);
    Ok(crate::tree_ssa::remember(&kind, prog))
}

/// ⭐⭐ PROVE A PART'S TIE: the program laid with its witness and proven at its kind's rate; the node proof carries the tie's io
/// and the claims it folds. `None` when any check fails (a lying witness makes no proof).
/// cons: none on state — the proof's bytes are returned to the caller and never written here; f(fixed constants) a part.
#[must_use]
pub fn prove_tie(inp: &TieInputs<'_>) -> Option<Vec<u8>> {
    let kinds: Vec<crate::tree_ssa::Kind> = inp.children.iter().map(|c| c.kind.clone()).collect();
    let kind = tie_kind(&kinds, inp.held);
    if crate::tree_ssa::sim_double_armed() {
        return double_tie(inp, kind);
    }
    let prog = tie_program(&kinds, inp.held).ok()?;
    let (b, claims) = tie_builder(inp, true).ok()?;
    if b.mismatch.is_some() {
        return None;
    }
    let (rows, laid) = crate::ssa::lay(&b).ok()?;
    if laid.nvars != prog.nvars {
        return None;
    }
    let cols = crate::ssa::execute(&b, &rows, &laid).ok()?;
    let proof = crate::ssa_door::prove_at(&laid, cols, crate::tree_ssa::kind_params(&kind))?;
    let io: [u32; RATE] = core::array::from_fn(|l| b.val(laid.statement[l]).as_canonical_u32());
    // a tie states its SLOTS, a constant — never W (a count a verifier compares is a count every verifier reads)
    let node = crate::tree_ssa::NodeProof { proof, nvars: laid.nvars, kind, io, claims, payments: PART_PAYMENTS };
    postcard::to_allocvec(&node).ok()
}

/// THE SIMULATOR'S BOUND DOUBLE OF A TIE (`tree_ssa::arm_sim_double`, test builds only): what [`prove_tie`] checks natively,
/// without the in-circuit verification of its children's proofs (a double child carries a marker, not a WHIR proof).
/// Kept: the part's shape, held slots neither real nor pad, reals front-packed, a pad's witness in every pad slot, each child's
/// kind and io equal to its proof's. The io is [`tie_io`] over the slots' preimages and the listed leaves, the one every
/// holder recomputes from the body (`verify_tie`). Not kept: the pad relation itself (`pad_holds` needs the pad's statement,
/// which the prover's inputs do not carry). The double proves nothing, so honest meshes only.
fn double_tie(inp: &TieInputs<'_>, kind: crate::tree_ssa::Kind) -> Option<Vec<u8>> {
    // every refusal names its check (fixed strings and counts only: a pad's fields are the producer's secrets)
    let no = |why: &str| -> Option<Vec<u8>> {
        eprintln!("[double-tie] ⛔ {why}");
        None
    };
    let s_n = PART_PAYMENTS;
    if inp.eps.len() != s_n || inp.sel.len() != s_n || inp.pads.len() != s_n || inp.held > HELD_MAX {
        return no(&format!("shape: {} eps, {} sel, {} pads, {} held for {s_n} slots", inp.eps.len(), inp.sel.len(), inp.pads.len(), inp.held));
    }
    let h0 = s_n - inp.held;
    if (h0..s_n).any(|i| inp.sel[i] || inp.pads[i].is_some()) {
        return no("a held slot is real or a pad");
    }
    let w = inp.sel.iter().take_while(|s| **s).count();
    if inp.sel[w..].iter().any(|s| *s) || (w..h0).any(|i| inp.pads[i].is_none()) {
        return no("reals are not front-packed, or a slot between the reals and the held ones has no pad");
    }
    // ⭐ DOUBLE-TIE-CHILD (lane speed5-tests, 2026-12-09): a child's `proof` is its INNER proof bytes (`node::tie_part` passes
    // `&np.proof[..]`, as the real tie's builder verifies them), so the double checks the child's marker states the child's kind,
    // io and its share of the part's payments — what the real tie proves in circuit. MEASURED why: it decoded those bytes as a
    // whole NodeProof, which they never are, and refused every part ("child 0 carries no node proof"), so no padded block proved.
    if inp.children.is_empty() || s_n % inp.children.len() != 0 {
        return no(&format!("{} children do not split the part's {s_n} slots", inp.children.len()));
    }
    let share = s_n / inp.children.len();
    for (i, c) in inp.children.iter().enumerate() {
        let io = c.io.map(|x| x.as_canonical_u32());
        if !c.proof.is_some_and(|p| crate::tree_ssa::is_double_mark(p, &c.kind, &io, share)) {
            return no(&format!("child {i}'s proof is no double of its kind and io over {share} payments"));
        }
    }
    let Some(t) = crate::tree_ssa::tree_of(s_n) else {
        return no("no part tree");
    };
    let Some(mut leaves) = tie_payout_leaves(&t, &inp.openings, w) else {
        return no(&format!("{} openings for the part's live paid merges at {w} real(s)", inp.openings.len()));
    };
    leaves.push(producer_fee_leaf(w, &inp.fee_sk));
    crate::tree_ssa::double_node(kind, tie_io(&inp.eps, &leaves), PART_PAYMENTS)
}

/// ⭐⭐ VERIFY A PART'S TIE against the io a holder recomputed from the body ([`tie_io`]), at the tie's kind over `child` with `held`
/// held slots (the verifier's own reading of the body, never the proof's).
#[must_use]
pub fn verify_tie(children: &[crate::tree_ssa::Kind], held: usize, io: &Lanes, root: &[u8]) -> bool {
    if tie_program(children, held).is_err() {
        return false;
    }
    crate::tree_ssa::verify_node_io(&tie_kind(children, held), io, PART_PAYMENTS, root)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pad_of(seed: u64, word: u64) -> (PaymentStatement, PadWitness) {
        let dg = |x: u64| -> Digest { core::array::from_fn(|i| (seed * 1_000 + x * 16 + i as u64 + 1) % 0x7F00_0000) };
        let pw = PadWitness { bound: dg(1), sk: [dg(2), dg(3)], fee_blind: dg(4) };
        let tags = pad_tags_of(&pw.bound, word, PAD_TAGS);
        let st = PaymentStatement {
            c0: pad_output_cm(&pw.sk[0]),
            c1: pad_output_cm(&pw.sk[1]),
            nf: tags[0],
            // ⭐⭐ SAT-PRIV step 3: a pad states two legs like any canon payment, its lc their fold
            lc: usdm_decider::whir_rec_block::payment_leaf_commit(&dg(5), &dg(9)),
            d: dg(6),
            t1: tags[1],
            fee: usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC,
            hours: 0,
            member: [[0; 8]; 4],
            tags,
            absence: Some([dg(5), dg(7), dg(8)]),
            epoch: 0,
            fee_cm: pad_fee_cm_of(&pw.fee_blind),
            lc_b: Some(dg(9)),
        };
        (st, pw)
    }

    /// ⭐⭐ SC9-PADS-TIE PIN — A QUIET PART'S TIE PROVES AND A LYING PAD MAKES NONE: a part of 32 pads over the cached all-dummy subtree
    /// (its child, W = 0, every merge not live) is proven by the tie node and verifies against the io a holder computes natively
    /// (`tie_native`); the same part with one pad output worth 1 is refused natively and makes no proof; and a verifier holding a
    /// different EP (a holder's body that is not the producer's) refuses the honest proof.
    /// TWO-PARTY-REVIEWED: the producer proves the tie; every holder verifies it from the body alone (`verify_tie` at `tie_io`).
    /// ⭐ ROOT-COST-1: a quiet part's TOP-LEVEL children (the all-dummy subtrees one level below the part root, as
    /// `node::prove_padded_parts` composes them for a tied part), their kinds, and the part root's io `tie_native` compares to.
    fn quiet_children() -> (Vec<crate::tree_ssa::NodeProof>, Vec<crate::tree_ssa::Kind>, Lanes) {
        let h = crate::tree_ssa::PART_HEIGHT;
        let ch = crate::tree_ssa::child_height(h);
        let kids: Vec<crate::tree_ssa::NodeProof> = (0..PART_PAYMENTS >> ch)
            .map(|_| postcard::from_bytes(crate::tree_ssa::dummy_subtree(ch).expect("the all-dummy subtree")).expect("a node proof"))
            .collect();
        let kinds = kids.iter().map(|k| k.kind.clone()).collect();
        let root: crate::tree_ssa::NodeProof = postcard::from_bytes(crate::tree_ssa::dummy_subtree(h).expect("the all-dummy part")).expect("a node proof");
        (kids, kinds, root.io.map(Fa4::from_u32))
    }

    fn tie_children(kids: &[crate::tree_ssa::NodeProof]) -> Vec<TieChild<'_>> {
        kids.iter()
            .map(|k| TieChild { kind: k.kind.clone(), claims: k.claims.clone(), proof: Some(&k.proof[..]), io: k.io.map(Fa4::from_u32) })
            .collect()
    }

    /// ⭐ DOUBLE-TIE-CHILD — the simulator's tie double, fed its children exactly as `node::tie_part` feeds them (each child's INNER
    /// proof bytes), ties a quiet part to the io a holder recomputes natively, and refuses a child whose marker is not its io's.
    /// RED before: it decoded the inner bytes as a whole node proof and refused every part.
    #[cfg(feature = "sim-double")]
    #[test]
    fn double_tie_proves_a_quiet_part_over_double_children_and_refuses_a_child_with_another_io() {
        crate::tree_ssa::arm_sim_double(true);
        let (kids, kinds, child_io) = quiet_children();
        let pads: Vec<(PaymentStatement, PadWitness)> = (0..PART_PAYMENTS as u64).map(|i| pad_of(10 + i, (i + 1) << usdm_decider::whir_rec_block::KEY_REFINE_BITS)).collect();
        let t = crate::tree_ssa::tree_of(PART_PAYMENTS).expect("a part tree");
        let opens: Vec<Lanes> = (0..crate::tree_ssa::paid_merges(&t).len()).map(|m| core::array::from_fn(|l| Fa4::from_u64(500 + 8 * m as u64 + l as u64))).collect();
        let fee_sk: Digest = core::array::from_fn(|i| 70 + i as u64);
        let slots: Vec<Result<PaymentStatement, (PaymentStatement, PadWitness)>> = pads.iter().cloned().map(Err).collect();
        let io = tie_native(&slots, 0, &opens, &fee_sk, &child_io).expect("an honest quiet part ties natively");
        fn inputs<'a>(children: Vec<TieChild<'a>>, pads: &[(PaymentStatement, PadWitness)], opens: &[Lanes], fee_sk: Digest) -> TieInputs<'a> {
            TieInputs {
                children,
                eps: pads.iter().map(|(st, _)| crate::tree_ssa::leaf_preimage(st).expect("a preimage")).collect(),
                sel: vec![false; PART_PAYMENTS],
                pads: pads.iter().map(|(st, pw)| Some(PadIn { tags: st.tags.clone(), pw: pw.clone() })).collect(),
                openings: opens.to_vec(),
                fee_sk,
                held: 0,
            }
        }
        let root = prove_tie(&inputs(tie_children(&kids), &pads, &opens, fee_sk)).expect("⛔ the double made no tie over double children");
        let np: crate::tree_ssa::NodeProof = postcard::from_bytes(&root).expect("a node proof");
        assert_eq!(np.kind, tie_kind(&kinds, 0), "⛔ the double's tie states another kind");
        assert_eq!(np.io, io.map(|x| x.as_canonical_u32()), "⛔ the double's tie is not the io a holder recomputes");
        let mut lying = tie_children(&kids);
        lying[0].io[0] += Fa4::ONE;
        assert!(prove_tie(&inputs(lying, &pads, &opens, fee_sk)).is_none(), "⛔ the double tied a child whose marker is not its io's");
        crate::tree_ssa::arm_sim_double(false);
    }

    #[test]
    fn sc9_pads_tie_a_quiet_parts_tie_proves_and_a_lying_pad_makes_none() {
        let (kids, kinds, child_io) = quiet_children();
        let pads: Vec<(PaymentStatement, PadWitness)> = (0..PART_PAYMENTS as u64).map(|i| pad_of(10 + i, (i + 1) << usdm_decider::whir_rec_block::KEY_REFINE_BITS)).collect();
        let t = crate::tree_ssa::tree_of(PART_PAYMENTS).expect("a part tree");
        let opens: Vec<Lanes> = (0..crate::tree_ssa::paid_merges(&t).len()).map(|m| core::array::from_fn(|l| Fa4::from_u64(500 + 8 * m as u64 + l as u64))).collect();
        let fee_sk: Digest = core::array::from_fn(|i| 70 + i as u64);
        let slots: Vec<Result<PaymentStatement, (PaymentStatement, PadWitness)>> = pads.iter().cloned().map(Err).collect();
        let io = tie_native(&slots, 0, &opens, &fee_sk, &child_io).expect("⛔ an honest quiet part does not tie natively");
        let inputs = |pads: &[(PaymentStatement, PadWitness)]| TieInputs {
            children: tie_children(&kids),
            eps: pads.iter().map(|(st, _)| crate::tree_ssa::leaf_preimage(st).expect("a preimage")).collect(),
            sel: vec![false; PART_PAYMENTS],
            pads: pads.iter().map(|(st, pw)| Some(PadIn { tags: st.tags.clone(), pw: pw.clone() })).collect(),
            openings: opens.clone(),
            fee_sk,
            held: 0,
        };
        let root = prove_tie(&inputs(&pads)).expect("⛔ the honest tie made no proof");
        assert!(verify_tie(&kinds, 0, &io, &root), "⛔ the honest tie does not verify at the holder's io");
        let mut other = pads.clone();
        // a holder's body that is not the producer's: the pad's leaf commitment moved together with its wrapper's first word
        // (canon pads carry their absence statement, whose first word IS the leaf commitment, `tree_ssa::canon_words`; moving
        // the commitment alone is a statement for another spend, which `leaf_preimage` refuses), so it still ties natively and
        // its io moves
        // ⭐⭐ SAT-PRIV step 3 (FIXTURE-DEFECT: this moved `lc` and set the wrapper's first word to it, which under two legs is a
        // statement no spend makes — `canon_words` checks `lc == P(absence[0], lc_b)` — so `leaf_preimage` refused it and the
        // honest "other body" never reached the tie; MEASURED agg42 on 441b80a6a, pad_tie.rs:747). Leg A's commitment moves and
        // the published lc is its fold with leg B's, as a holder's other honest body would state.
        if let Some(a) = other[3].0.absence.as_mut() {
            a[0][2] += 1;
        }
        let moved_a = other[3].0.absence.expect("a canon pad states its absence words")[0];
        other[3].0.lc = usdm_decider::whir_rec_block::payment_leaf_commit(&moved_a, &other[3].0.lc_b.expect("a canon pad states leg B"));
        let other_slots: Vec<_> = other.iter().cloned().map(Err).collect();
        let other_io = tie_native(&other_slots, 0, &opens, &fee_sk, &child_io).expect("the other body ties natively too");
        assert!(!verify_tie(&kinds, 0, &other_io, &root), "⛔ the tie verified at another body's io");
        let mut lie = pads.clone();
        lie[5].0.c1 = usdm_decider::whir_rec_block::asset_note_cm(1, usdm_decider::whir_rec_block::USDM_ASSET_TAG, lie[5].1.sk[1]);
        let lie_slots: Vec<_> = lie.iter().cloned().map(Err).collect();
        assert!(tie_native(&lie_slots, 0, &opens, &fee_sk, &child_io).is_none(), "⛔ a pad worth 1 tied natively");
        assert!(prove_tie(&inputs(&lie)).is_none(), "⛔ a pad worth 1 made a tie proof");
    }

    /// ⭐⭐ OBJ-ROOM PIN — A HELD SLOT IS THE DUMMY AND NOTHING ELSE: a part of 30 pads and 2 held slots over the all-dummy subtree ties
    /// natively and in circuit, and verifies only at its own held count (a verifier reading 0 or 3 refuses it); a held slot whose EP
    /// is a pad's (well-formed, false in one place: it is no dummy) makes no proof; a held slot handed a pad makes no proof; and a
    /// slot list that does not fill the part with its held slots ties nowhere.
    /// TWO-PARTY-REVIEWED: the producer proves the tie at its held count; every holder verifies it at the held count it reads.
    #[test]
    fn obj_room_a_held_slot_is_the_dummy_and_nothing_else() {
        let (kids, kinds, child_io) = quiet_children();
        let held = 2usize;
        let n = PART_PAYMENTS - held;
        let pads: Vec<(PaymentStatement, PadWitness)> = (0..n as u64).map(|i| pad_of(40 + i, (i + 1) << usdm_decider::whir_rec_block::KEY_REFINE_BITS)).collect();
        let t = crate::tree_ssa::tree_of(PART_PAYMENTS).expect("a part tree");
        let opens: Vec<Lanes> = (0..crate::tree_ssa::paid_merges(&t).len()).map(|m| core::array::from_fn(|l| Fa4::from_u64(900 + 8 * m as u64 + l as u64))).collect();
        let fee_sk: Digest = core::array::from_fn(|i| 90 + i as u64);
        let slots: Vec<Result<PaymentStatement, (PaymentStatement, PadWitness)>> = pads.iter().cloned().map(Err).collect();
        let io = tie_native(&slots, held, &opens, &fee_sk, &child_io).expect("⛔ an honest held part does not tie natively");
        assert!(tie_native(&slots, held + 1, &opens, &fee_sk, &child_io).is_none(), "⛔ a slot list short of the part tied natively");
        let dummy = crate::tree_ssa::dummy_preimage().expect("the dummy preimage").clone();
        let inputs = |eps_last: Vec<Fa4>, pad_last: Option<PadIn>| {
            let mut eps: Vec<Vec<Fa4>> = pads.iter().map(|(st, _)| crate::tree_ssa::leaf_preimage(st).expect("a preimage")).collect();
            let mut pins: Vec<Option<PadIn>> = pads.iter().map(|(st, pw)| Some(PadIn { tags: st.tags.clone(), pw: pw.clone() })).collect();
            eps.push(dummy.clone());
            pins.push(None);
            eps.push(eps_last);
            pins.push(pad_last);
            TieInputs {
                children: tie_children(&kids),
                eps,
                sel: vec![false; PART_PAYMENTS],
                pads: pins,
                openings: opens.clone(),
                fee_sk,
                held,
            }
        };
        let root = prove_tie(&inputs(dummy.clone(), None)).expect("⛔ the honest held tie made no proof");
        assert!(verify_tie(&kinds, held, &io, &root), "⛔ the honest held tie does not verify at its held count");
        assert!(!verify_tie(&kinds, 0, &io, &root), "⛔ the held tie verified as a tie of no held slot");
        assert!(!verify_tie(&kinds, held + 1, &io, &root), "⛔ the held tie verified at another held count");
        let (pst, ppw) = pad_of(99, 7 << usdm_decider::whir_rec_block::KEY_REFINE_BITS);
        let pep = crate::tree_ssa::leaf_preimage(&pst).expect("a preimage");
        assert!(prove_tie(&inputs(pep.clone(), None)).is_none(), "⛔ a held slot carrying a pad's EP made a tie proof");
        assert!(
            prove_tie(&inputs(pep, Some(PadIn { tags: pst.tags.clone(), pw: ppw }))).is_none(),
            "⛔ a held slot handed a pad made a tie proof"
        );
    }

    /// ⛔⛔ A-F193 PIN — A PAD STATES EVERY TAG'S LANE 0 AS A REAL PAYMENT DOES: the whole key word, its refining bits included (the
    /// spend gate's claim tag `tag1[0] = kw_o`, U1g'), so the first byte of a pad's tag 1 is the word's low byte, never a constant 0.
    /// RED before the fix: row 1 cleared the 11 refining bits, so `tags[1][0]` was `word & !0x7ff` and the byte form began with 0.
    /// The words below each carry nonzero refining bits (a payment's do: the wallet's key word is the seed's, uniform below 2^24).
    #[test]
    fn a_f193_every_pad_tag_states_the_whole_key_word_as_a_payment_does() {
        use usdm_decider::whir_rec_block::KEY_REFINE_BITS;
        for (seed, word) in [(3u64, (33u64 << KEY_REFINE_BITS) | 0x5a), (4, (7 << KEY_REFINE_BITS) | 0x7ff), (5, 0x00ab_cdef)] {
            let (st, pw) = pad_of(seed, word);
            assert!(pad_holds(&st, &pw), "⛔ a pad fails its own relation");
            for (k, t) in st.tags.iter().enumerate() {
                assert_eq!(t[0], word, "⛔ pad tag {k}'s lane 0 is not the whole key word (a payment's form)");
            }
            assert_eq!(st.t1[0], word, "⛔ the pad's claim tag lane 0 is not the whole key word");
            let b1 = usdm_decider::poseidon2_compress::digest_to_bytes(&st.tags[1]);
            assert_eq!(u64::from(b1[0]), word & 0xff, "⛔ a pad's tag 1 first byte is not the word's low byte (the pad-real feature)");
            assert_ne!(b1[0], 0, "⛔ a pad's tag 1 began with the constant byte 0");
        }
    }

    /// ⭐⭐ SC9-PADS-TIE PIN — THE PAD RELATION HOLDS FOR A PAD AND FOR NOTHING ELSE: a pad's statement holds under its own secrets;
    /// one output worth 1, a fee commitment of the flat fee, a tag off the decoy derivation, a claim tag that is not row 1, and
    /// another bound each refuse; the real count's commitment binds the count; and the tie's io moves with any EP, any payout leaf
    /// and the count's commitment.
    /// TWO-PARTY-REVIEWED: the producer's pad (node `pad`) against the tie's relation, natively (the circuit is pinned to this).
    #[test]
    fn sc9_pads_tie_the_pad_relation_holds_for_a_pad_and_nothing_else() {
        let word = 33 << usdm_decider::whir_rec_block::KEY_REFINE_BITS;
        let (st, pw) = pad_of(1, word);
        assert!(pad_holds(&st, &pw), "⛔ a pad fails its own relation");
        let mut a = st.clone();
        a.c1 = usdm_decider::whir_rec_block::asset_note_cm(1, usdm_decider::whir_rec_block::USDM_ASSET_TAG, pw.sk[1]);
        assert!(!pad_holds(&a, &pw), "⛔ a pad output worth 1 held");
        let mut b = st.clone();
        b.fee_cm = usdm_decider::whir_rec_block::fee_commitment(usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC, &pw.fee_blind);
        assert!(!pad_holds(&b, &pw), "⛔ a pad committing the flat fee held");
        let mut c = st.clone();
        c.tags[1][3] ^= 1;
        assert!(!pad_holds(&c, &pw), "⛔ a tag off the decoy derivation held");
        let mut d = st.clone();
        d.t1 = d.tags[0];
        assert!(!pad_holds(&d, &pw), "⛔ a claim tag that is not row 1 held");
        assert!(!pad_holds(&st, &pad_of(2, word).1), "⛔ another bound's relation held");
        let sk: Digest = core::array::from_fn(|i| 9 + i as u64);
        assert_ne!(producer_fee_leaf(3, &sk), producer_fee_leaf(4, &sk), "⛔ the fee leaf does not bind the count");
        let ep = crate::tree_ssa::leaf_preimage(&st).expect("a pad's preimage");
        let leaves = vec![[Fa4::ONE; RATE]; 2];
        let io = tie_io(&[ep.clone(), ep.clone()], &leaves);
        let mut ep2 = ep.clone();
        ep2[0] += Fa4::ONE;
        assert_ne!(tie_io(&[ep.clone(), ep2], &leaves), io, "⛔ another EP kept the tie's io");
        assert_ne!(tie_io(&[ep.clone(), ep.clone()], &[[Fa4::ONE; RATE], [Fa4::TWO; RATE]]), io, "⛔ another payout leaf kept the io");
        let mut l2 = leaves.clone();
        l2[1] = producer_fee_leaf(2, &sk);
        assert_ne!(tie_io(&[ep.clone(), ep], &l2), io, "⛔ another fee leaf kept the io");
    }

    /// ⭐⭐ SC9-PADS-FEES PIN — THE PRODUCER FEE NOTE CONSERVES AND HIDES THE COUNT ONLY IN ITS VALUE: for every count W of a full part
    /// the listed leaves create exactly F·W (the live shares plus the fee note's value), a quiet part's fee note is worth 0, and the
    /// fee leaf is an ordinary note commitment (another key, another leaf; the same key and count, the same leaf).
    /// TWO-PARTY-REVIEWED: the producer makes the leaf; the fold credits it as a listed leaf.
    #[test]
    fn sc9_pads_fees_the_producer_fee_note_conserves_for_every_count() {
        use usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC;
        let t = crate::tree_ssa::tree_of(PART_PAYMENTS).expect("a part tree");
        for w in 0..=PART_PAYMENTS {
            let live = crate::tree_ssa::live_paid_merges(&t, w).iter().filter(|(_, l)| *l).count() as u64;
            assert_eq!(
                producer_fee_value(w) + crate::span_fold_ssa::PAYOUT_SHARE * live,
                PROTOCOL_FEE_ATOMIC * w as u64,
                "⛔ the listed leaves of a {w}-real part do not create exactly its fees"
            );
        }
        assert_eq!(producer_fee_value(0), 0, "⛔ a quiet part's fee note is worth something");
        let (a, b): (Digest, Digest) = ([1; 8], [2; 8]);
        assert_ne!(producer_fee_leaf(5, &a), producer_fee_leaf(5, &b), "⛔ two keys made one fee leaf");
        assert_eq!(producer_fee_leaf(5, &a), producer_fee_leaf(5, &a), "⛔ the fee leaf is not a function of its key and count");
    }
}
